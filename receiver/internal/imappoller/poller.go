package imappoller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/mail"
	"sync"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/configstore"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/pipeline"
)

const (
	IdleStateDisabled     = "disabled"
	IdleStateConnected    = "connected"
	IdleStateUnsupported  = "unsupported"
	IdleStateReconnecting = "reconnecting"

	DefaultIdleRefresh = 25 * time.Minute
)

// MailboxMessage represents a single raw message fetched with BODY.PEEK[].
type MailboxMessage struct {
	UID uint32
	Raw []byte
}

// Client abstracts the IMAP operations required by Poller.
type Client interface {
	SupportsIDLE() bool
	SelectFolder(ctx context.Context, folder string) error
	ListUIDs(ctx context.Context) ([]uint32, error)
	FetchPEEK(ctx context.Context, uid uint32) ([]byte, error)
	MarkRead(ctx context.Context, uid uint32) error
	DeleteAndExpunge(ctx context.Context, uid uint32) error
	Move(ctx context.Context, uid uint32, archiveFolder string) error
	Idle(ctx context.Context, maxDuration time.Duration, onExists func()) error
	Close() error
}

// Dialer opens an authenticated TLS IMAP client session.
type Dialer func(ctx context.Context, cfg configstore.IMAPConfig) (Client, error)

// Processor abstracts the pipeline methods used by Poller.
type Processor interface {
	ProcessEncrypted(ctx context.Context, channel string, rawEnc []byte) pipeline.Result
	ProcessPlain(ctx context.Context, rawEmail []byte, envelopeTo string) pipeline.Result
}

// Poller fetches fallback encrypted (.enc) and optional plain emails over IMAP SSL,
// supporting live config hot-reloading and optional RFC 2177 IDLE real-time push.
type Poller struct {
	cfgStore  *configstore.ConfigStore
	processor Processor
	dialer    Dialer
	reporter  pipeline.AlertReporter

	idleRefresh time.Duration
	backoffBase time.Duration

	manualCh chan struct{}
	syncMu   sync.Mutex

	stateMu   sync.RWMutex
	idleState string
	lastError string
}

// New constructs a new IMAP Poller.
func New(cfgStore *configstore.ConfigStore, processor Processor, dialer Dialer) *Poller {
	return &Poller{
		cfgStore:    cfgStore,
		processor:   processor,
		dialer:      dialer,
		idleRefresh: DefaultIdleRefresh,
		backoffBase: 5 * time.Second,
		manualCh:    make(chan struct{}, 1),
		idleState:   IdleStateDisabled,
	}
}

// SetAlertReporter attaches an optional AlertReporter for Telegram notifications.
func (p *Poller) SetAlertReporter(r pipeline.AlertReporter) {
	p.reporter = r
}

// TriggerManual schedules an immediate IMAP sync pass.
func (p *Poller) TriggerManual() {
	select {
	case p.manualCh <- struct{}{}:
	default:
	}
}

// IdleState returns the current IDLE status ("disabled", "connected", "unsupported", "reconnecting").
func (p *Poller) IdleState() string {
	p.stateMu.RLock()
	defer p.stateMu.RUnlock()
	return p.idleState
}

func (p *Poller) setIdleState(state string) {
	p.stateMu.Lock()
	p.idleState = state
	p.stateMu.Unlock()
}

// LastError returns the most recent IMAP sync error string, if any.
func (p *Poller) LastError() string {
	p.stateMu.RLock()
	defer p.stateMu.RUnlock()
	return p.lastError
}

func (p *Poller) setLastError(err error) {
	p.stateMu.Lock()
	if err == nil {
		p.lastError = ""
	} else {
		p.lastError = err.Error()
	}
	p.stateMu.Unlock()
}

// TestConnection verifies login and readability of all configured folders.
// Always bounded by a 12-second timeout so diagnostics never hang indefinitely.
func (p *Poller) TestConnection(ctx context.Context, cfg configstore.IMAPConfig) (time.Duration, error) {
	start := time.Now()
	if cfg.Host == "" {
		return 0, errors.New("imappoller: host is required")
	}
	testCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	client, err := p.dialer(testCtx, cfg)
	if err != nil {
		log.Printf("imappoller: test connection %s:%d failed in %s: %v", cfg.Host, cfg.Port, time.Since(start).Truncate(time.Millisecond), err)
		return time.Since(start), err
	}
	defer client.Close()

	folders := cfg.Folders
	if len(folders) == 0 {
		folders = []string{"INBOX"}
	}
	for _, f := range folders {
		if err := client.SelectFolder(testCtx, f); err != nil {
			log.Printf("imappoller: test connection select %q failed in %s: %v", f, time.Since(start).Truncate(time.Millisecond), err)
			return time.Since(start), fmt.Errorf("select folder %q: %w", f, err)
		}
	}
	log.Printf("imappoller: test connection %s:%d ok in %s", cfg.Host, cfg.Port, time.Since(start).Truncate(time.Millisecond))
	return time.Since(start), nil
}

// Probe checks connectivity using the currently saved IMAP configuration.
func (p *Poller) Probe(ctx context.Context) (time.Duration, bool, error) {
	cfg, err := p.cfgStore.GetIMAP()
	if err != nil {
		return 0, false, err
	}
	if !cfg.Enabled {
		return 0, false, nil
	}
	lat, err := p.TestConnection(ctx, cfg)
	return lat, true, err
}

// Run manages the dynamic poll ticker and optional IDLE watcher, reacting
// immediately to configstore reload notifications without restarting.
func (p *Poller) Run(ctx context.Context) {
	reloadCh := p.cfgStore.ReloadChan()

	var (
		ticker     *time.Ticker
		tickerC    <-chan time.Time
		idleCancel context.CancelFunc
		idleDone   chan struct{}
	)

	stopAll := func() {
		if ticker != nil {
			ticker.Stop()
			ticker = nil
			tickerC = nil
		}
		if idleCancel != nil {
			idleCancel()
			<-idleDone
			idleCancel = nil
			idleDone = nil
		}
		p.setIdleState(IdleStateDisabled)
	}
	defer stopAll()

	applyConfig := func() {
		stopAll()
		cfg, err := p.cfgStore.GetIMAP()
		if err != nil {
			log.Printf("imappoller: load config error: %v", err)
			p.setLastError(err)
			return
		}
		if !cfg.Enabled || cfg.Host == "" {
			log.Printf("imappoller: disabled")
			return
		}

		log.Printf("imappoller: active (host=%s port=%d interval=%ds idle=%v folders=%v)", cfg.Host, cfg.Port, cfg.PollIntervalSeconds, cfg.IdleEnabled, cfg.Folders)
		// Immediate sync when enabled or reconfigured
		_, _ = p.SyncOnce(ctx)

		interval := time.Duration(cfg.PollIntervalSeconds) * time.Second
		if interval <= 0 {
			interval = 60 * time.Second
		}
		ticker = time.NewTicker(interval)
		tickerC = ticker.C

		if cfg.IdleEnabled && len(cfg.Folders) > 0 {
			idleCtx, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			idleCancel = cancel
			idleDone = done
			go func(c configstore.IMAPConfig) {
				defer close(done)
				p.runIDLELoop(idleCtx, c)
			}(cfg)
		}
	}

	applyConfig()

	for {
		select {
		case <-ctx.Done():
			return
		case <-reloadCh:
			applyConfig()
		case <-p.manualCh:
			_, _ = p.SyncOnce(ctx)
		case <-tickerC:
			_, _ = p.SyncOnce(ctx)
		}
	}
}

func (p *Poller) runIDLELoop(ctx context.Context, cfg configstore.IMAPConfig) {
	primaryFolder := cfg.Folders[0]
	backoff := p.backoffBase
	maxBackoff := 60 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}

		client, err := p.dialer(ctx, cfg)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			p.setIdleState(IdleStateReconnecting)
			log.Printf("imappoller: IDLE dial failed (fallback polling active): %v", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		if !client.SupportsIDLE() {
			_ = client.Close()
			p.setIdleState(IdleStateUnsupported)
			log.Printf("imappoller: server does not advertise IDLE capability; degrading to polling")
			return
		}

		if err := client.SelectFolder(ctx, primaryFolder); err != nil {
			_ = client.Close()
			if ctx.Err() != nil {
				return
			}
			p.setIdleState(IdleStateReconnecting)
			log.Printf("imappoller: IDLE select %q failed: %v", primaryFolder, err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		backoff = p.backoffBase
		p.setIdleState(IdleStateConnected)
		log.Printf("imappoller: IDLE connected on folder=%q (refresh=%s)", primaryFolder, p.idleRefresh)

		err = client.Idle(ctx, p.idleRefresh, func() {
			p.TriggerManual()
		})
		_ = client.Close()

		if ctx.Err() != nil {
			return
		}
		if err != nil {
			p.setIdleState(IdleStateReconnecting)
			log.Printf("imappoller: IDLE session ended with error (reconnecting): %v", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		} else {
			// Normal refresh interval completed; trigger a quick safety sync before re-entering IDLE.
			p.TriggerManual()
		}
	}
}

// SyncOnce scans all configured folders using BODY.PEEK[] and processes matching messages.
func (p *Poller) SyncOnce(ctx context.Context) (int, error) {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()

	cfg, err := p.cfgStore.GetIMAP()
	if err != nil {
		p.setLastError(err)
		return 0, err
	}
	if !cfg.Enabled || cfg.Host == "" {
		return 0, nil
	}

	client, err := p.dialer(ctx, cfg)
	if err != nil {
		p.setLastError(err)
		log.Printf("imappoller: dial %s:%d failed: %v", cfg.Host, cfg.Port, err)
		if p.reporter != nil {
			_, _ = p.reporter.ReportFailure(ctx, "imap", err.Error())
		}
		return 0, fmt.Errorf("imappoller: dial: %w", err)
	}
	defer client.Close()
	p.setLastError(nil)
	if p.reporter != nil {
		p.reporter.ReportSuccess("imap")
	}

	processed := 0
	consecTempErrs := 0
	for _, folder := range cfg.Folders {
		if ctx.Err() != nil {
			return processed, ctx.Err()
		}
		if err := client.SelectFolder(ctx, folder); err != nil {
			log.Printf("imappoller: select folder %q failed: %v", folder, err)
			continue
		}
		uids, err := client.ListUIDs(ctx)
		if err != nil {
			log.Printf("imappoller: list UIDs in folder %q failed: %v", folder, err)
			continue
		}

		for _, uid := range uids {
			if ctx.Err() != nil {
				return processed, ctx.Err()
			}
			raw, err := client.FetchPEEK(ctx, uid)
			if err != nil {
				log.Printf("imappoller: fetch uid=%d in folder %q failed: %v", uid, folder, err)
				continue
			}
			if !matchesMessageSender(raw, cfg.AllowedSenders) {
				continue
			}

			encs, encErr := ExtractEncAttachments(raw)
			if encErr != nil {
				// Never fall through to imap-plain or delete when a .enc attachment failed decoding.
				log.Printf("imappoller: extract .enc attachment failed folder=%q uid=%d: %v", folder, uid, encErr)
				if p.reporter != nil {
					_, _ = p.reporter.ReportCritical(
						ctx,
						fmt.Sprintf("imap-bad-enc:%s:%d", folder, uid),
						"IMAP .enc 附件解析/解码失败",
						fmt.Sprintf("folder=%s uid=%d err=%v", folder, uid, encErr),
					)
				}
				continue
			}
			if len(encs) > 0 {
				allDelivered := true
				var lastTempErr error
				for _, enc := range encs {
					res := p.processor.ProcessEncrypted(ctx, pipeline.ChannelIMAP, enc)
					processed++
					// Never mark read, move, or delete unless EVERY attachment was
					// actually delivered (or confirmed duplicate in SQLite).
					// Keeping PermErr messages untouched prevents silent data loss
					// during server misconfigurations (e.g. LMTP 503/550 or wrong key).
					if res.Err != nil && !res.Duplicate {
						allDelivered = false
						if res.TempErr {
							lastTempErr = res.Err
						}
					} else {
						consecTempErrs = 0
					}
				}
				if allDelivered {
					p.applyPostActions(ctx, client, uid, cfg)
				} else if lastTempErr != nil {
					consecTempErrs++
					if consecTempErrs >= 3 {
						log.Printf("imappoller: aborting batch after %d consecutive transient errors (will retry next cycle)", consecTempErrs)
						return processed, lastTempErr
					}
				}
				continue
			}

			// No .enc attachment present
			if !cfg.FetchPlainEmails {
				continue
			}
			res := p.processor.ProcessPlain(ctx, raw, cfg.PlainFallbackTo)
			processed++
			if res.Err == nil || res.Duplicate {
				consecTempErrs = 0
				p.applyPostActions(ctx, client, uid, cfg)
			} else if res.TempErr {
				consecTempErrs++
				if consecTempErrs >= 3 {
					log.Printf("imappoller: aborting batch after %d consecutive transient errors (will retry next cycle)", consecTempErrs)
					return processed, res.Err
				}
			}
		}
	}
	return processed, nil
}

func (p *Poller) applyPostActions(ctx context.Context, client Client, uid uint32, cfg configstore.IMAPConfig) {
	if cfg.MarkRead {
		if err := client.MarkRead(ctx, uid); err != nil {
			log.Printf("imappoller: mark read uid=%d failed: %v", uid, err)
			if p.reporter != nil {
				_, _ = p.reporter.ReportCritical(ctx, fmt.Sprintf("imap-mark-read:%d", uid), "IMAP 标记已读失败", fmt.Sprintf("uid=%d err=%v", uid, err))
			}
		}
	}
	switch cfg.PostAction {
	case configstore.PostActionKeep:
		// Leave in folder; SQLite dedup skips it on future scans.
	case configstore.PostActionDelete:
		if err := client.DeleteAndExpunge(ctx, uid); err != nil {
			log.Printf("imappoller: delete uid=%d failed: %v", uid, err)
			if p.reporter != nil {
				_, _ = p.reporter.ReportCritical(ctx, fmt.Sprintf("imap-delete:%d", uid), "IMAP 删除邮件失败", fmt.Sprintf("uid=%d err=%v", uid, err))
			}
		}
	case configstore.PostActionMove:
		if err := client.Move(ctx, uid, cfg.ArchiveFolder); err != nil {
			log.Printf("imappoller: move uid=%d to %q failed: %v", uid, cfg.ArchiveFolder, err)
			if p.reporter != nil {
				_, _ = p.reporter.ReportCritical(ctx, fmt.Sprintf("imap-archive:%d", uid), "IMAP 归档邮件失败", fmt.Sprintf("uid=%d folder=%s err=%v", uid, cfg.ArchiveFolder, err))
			}
		}
	}
}

func matchesMessageSender(rawEmail []byte, allowed string) bool {
	if allowed == "" || allowed == "*" {
		return true
	}
	msg, err := mail.ReadMessage(bytes.NewReader(rawEmail))
	if err != nil {
		return false
	}
	return MatchesSender(msg.Header.Get("From"), allowed)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
