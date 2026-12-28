package r2poller

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/pipeline"
)

const (
	DefaultPollInterval   = 5 * time.Minute
	DefaultDebounceWindow = 5 * time.Second
	pendingPrefix         = "pending/"
	failedPrefix          = "failed/"
)

// ObjectMeta represents minimal metadata for an R2 object.
type ObjectMeta struct {
	Key  string
	Size int64
}

// S3API abstracts the minimal R2 S3-compatible operations needed by Poller.
type S3API interface {
	ListPrefix(ctx context.Context, prefix string) ([]ObjectMeta, error)
	GetObject(ctx context.Context, key string) ([]byte, error)
	CopyObject(ctx context.Context, srcKey, dstKey string) error
	DeleteObject(ctx context.Context, key string) error
}

// Processor abstracts pipeline.Pipeline.ProcessEncrypted.
type Processor interface {
	ProcessEncrypted(ctx context.Context, channel string, rawEnc []byte) pipeline.Result
}

// Poller pulls encrypted .enc envelopes from R2 pending/ on startup, doorbell
// wake signals (debounced + single-flight), manual trigger, and a fallback ticker.
type Poller struct {
	s3             S3API
	processor      Processor
	reporter       pipeline.AlertReporter
	pollInterval   time.Duration
	debounceWindow time.Duration

	doorbellCh chan struct{}
	manualCh   chan struct{}

	syncMu         sync.Mutex
	lastDoorbellNs atomic.Int64
	lastSyncNs     atomic.Int64
	lastErrorMu    sync.RWMutex
	lastError      string
}

// New constructs a new R2 Poller.
func New(s3 S3API, processor Processor, pollInterval time.Duration) *Poller {
	if pollInterval <= 0 {
		pollInterval = DefaultPollInterval
	}
	return &Poller{
		s3:             s3,
		processor:      processor,
		pollInterval:   pollInterval,
		debounceWindow: DefaultDebounceWindow,
		doorbellCh:     make(chan struct{}, 1),
		manualCh:       make(chan struct{}, 1),
	}
}

// SetAlertReporter attaches an optional AlertReporter for Telegram notifications.
func (p *Poller) SetAlertReporter(r pipeline.AlertReporter) {
	p.reporter = r
}

// SetDebounceWindow overrides the default 2-second doorbell coalescing window (useful in tests).
func (p *Poller) SetDebounceWindow(d time.Duration) {
	if d > 0 {
		p.debounceWindow = d
	}
}

// TriggerDoorbell records the doorbell timestamp and schedules a debounced R2 sync.
func (p *Poller) TriggerDoorbell() {
	p.lastDoorbellNs.Store(time.Now().UnixNano())
	select {
	case p.doorbellCh <- struct{}{}:
	default:
	}
}

// TriggerManual schedules an immediate R2 sync without debounce delay.
func (p *Poller) TriggerManual() {
	select {
	case p.manualCh <- struct{}{}:
	default:
	}
}

// LastDoorbellAt returns the time of the most recently received doorbell signal.
func (p *Poller) LastDoorbellAt() time.Time {
	ns := p.lastDoorbellNs.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// LastSyncAt returns the time of the most recent sync attempt.
func (p *Poller) LastSyncAt() time.Time {
	ns := p.lastSyncNs.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// LastError returns the error message from the most recent failed sync, if any.
func (p *Poller) LastError() string {
	p.lastErrorMu.RLock()
	defer p.lastErrorMu.RUnlock()
	return p.lastError
}

func (p *Poller) setLastError(err error) {
	p.lastErrorMu.Lock()
	defer p.lastErrorMu.Unlock()
	if err == nil {
		p.lastError = ""
	} else {
		p.lastError = err.Error()
	}
}

// Probe tests R2 connectivity and returns latency.
func (p *Poller) Probe(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	_, err := p.s3.ListPrefix(ctx, pendingPrefix)
	return time.Since(start), err
}

// Run executes an immediate startup sync, then handles doorbell coalescing,
// manual sync triggers, and the low-frequency fallback ticker until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) {
	_, _ = p.SyncOnce(ctx)

	ticker := time.NewTicker(p.pollInterval)
	defer ticker.Stop()

	var debounceTimer *time.Timer
	var debounceC <-chan time.Time

	stopTimer := func() {
		if debounceTimer != nil {
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
			debounceTimer = nil
			debounceC = nil
		}
	}
	defer stopTimer()

	for {
		select {
		case <-ctx.Done():
			return
		case <-p.doorbellCh:
			if debounceTimer == nil {
				debounceTimer = time.NewTimer(p.debounceWindow)
				debounceC = debounceTimer.C
			}
		case <-debounceC:
			debounceTimer = nil
			debounceC = nil
			_, _ = p.SyncOnce(ctx)
		case <-p.manualCh:
			stopTimer()
			_, _ = p.SyncOnce(ctx)
		case <-ticker.C:
			_, _ = p.SyncOnce(ctx)
		}
	}
}

// SyncOnce lists R2 pending/ in chronological order and processes each .enc object.
// Protected by syncMu so at most one sync runs at a time.
func (p *Poller) SyncOnce(ctx context.Context) (int, error) {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()

	p.lastSyncNs.Store(time.Now().UnixNano())

	objects, err := p.s3.ListPrefix(ctx, pendingPrefix)
	if err != nil {
		p.setLastError(err)
		log.Printf("r2poller: list pending/ failed: %v", err)
		if p.reporter != nil {
			_, _ = p.reporter.ReportFailure(ctx, "r2", err.Error())
		}
		return 0, fmt.Errorf("r2poller: list pending/: %w", err)
	}
	p.setLastError(nil)
	if p.reporter != nil {
		p.reporter.ReportSuccess("r2")
	}

	sort.Slice(objects, func(i, j int) bool {
		return objects[i].Key < objects[j].Key
	})

	processed := 0
	consecTempErrs := 0
	for _, obj := range objects {
		if ctx.Err() != nil {
			return processed, ctx.Err()
		}
		if !strings.HasSuffix(strings.ToLower(obj.Key), ".enc") {
			continue
		}

		raw, err := p.s3.GetObject(ctx, obj.Key)
		if err != nil {
			log.Printf("r2poller: get %s failed (will retry): %v", obj.Key, err)
			continue
		}

		res := p.processor.ProcessEncrypted(ctx, pipeline.ChannelR2, raw)
		processed++

		switch {
		case res.Err == nil || res.Duplicate:
			consecTempErrs = 0
			if res.Duplicate {
				log.Printf("r2poller: duplicate %s id=%s (deleting from pending/)", obj.Key, res.ID)
			} else {
				log.Printf("r2poller: delivered %s id=%s latency=%dms", obj.Key, res.ID, res.LatencyMS)
			}
			if err := p.s3.DeleteObject(ctx, obj.Key); err != nil {
				log.Printf("r2poller: delete %s after delivery failed: %v", obj.Key, err)
				if p.reporter != nil {
					_, _ = p.reporter.ReportCritical(ctx, "r2-delete:"+obj.Key, "R2 投递后删除对象失败", fmt.Sprintf("key=%s err=%v", obj.Key, err))
				}
			}
		case res.TempErr:
			consecTempErrs++
			log.Printf("r2poller: transient error on %s (keeping for retry): %v", obj.Key, res.Err)
			if consecTempErrs >= 3 {
				log.Printf("r2poller: aborting batch after %d consecutive transient errors (will retry next cycle)", consecTempErrs)
				return processed, res.Err
			}
		case res.PermErr:
			suffix := strings.TrimPrefix(obj.Key, pendingPrefix)
			dstKey := failedPrefix + suffix
			if err := p.s3.CopyObject(ctx, obj.Key, dstKey); err != nil {
				log.Printf("r2poller: copy %s -> %s failed: %v", obj.Key, dstKey, err)
				if p.reporter != nil {
					_, _ = p.reporter.ReportCritical(ctx, "r2-failed-copy:"+obj.Key, "R2 迁移至 failed/ 失败", fmt.Sprintf("key=%s err=%v", obj.Key, err))
				}
				continue
			}
			if err := p.s3.DeleteObject(ctx, obj.Key); err != nil {
				log.Printf("r2poller: delete %s after moving to failed/ failed: %v", obj.Key, err)
				if p.reporter != nil {
					_, _ = p.reporter.ReportCritical(ctx, "r2-failed-del:"+obj.Key, "R2 清理原 pending/ 对象失败", fmt.Sprintf("key=%s err=%v", obj.Key, err))
				}
			}
			log.Printf("r2poller: moved permanently failed object %s -> %s: %v", obj.Key, dstKey, res.Err)
			if p.reporter != nil {
				_, _ = p.reporter.ReportCritical(ctx, "r2-failed:"+obj.Key, "R2 对象已迁入 failed/", fmt.Sprintf("key=%s id=%s err=%v", dstKey, res.ID, res.Err))
			}
		}
	}
	return processed, nil
}

// ReplayFailed moves all .enc objects from failed/ back to pending/ so they are
// re-processed on the next sync. Copies each object first and deletes the
// failed/ copy only after CopyObject succeeds (zero data loss).
func (p *Poller) ReplayFailed(ctx context.Context) (int, error) {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()

	objects, err := p.s3.ListPrefix(ctx, failedPrefix)
	if err != nil {
		log.Printf("r2poller: replay list failed/ error: %v", err)
		return 0, fmt.Errorf("r2poller: list failed/: %w", err)
	}

	sort.Slice(objects, func(i, j int) bool {
		return objects[i].Key < objects[j].Key
	})

	replayed := 0
	for _, obj := range objects {
		if ctx.Err() != nil {
			return replayed, ctx.Err()
		}
		if !strings.HasSuffix(strings.ToLower(obj.Key), ".enc") {
			continue
		}
		suffix := strings.TrimPrefix(obj.Key, failedPrefix)
		dstKey := pendingPrefix + suffix
		if err := p.s3.CopyObject(ctx, obj.Key, dstKey); err != nil {
			log.Printf("r2poller: replay copy %s -> %s failed: %v", obj.Key, dstKey, err)
			return replayed, fmt.Errorf("r2poller: replay copy %s: %w", obj.Key, err)
		}
		if err := p.s3.DeleteObject(ctx, obj.Key); err != nil {
			log.Printf("r2poller: replay delete %s after copy failed: %v", obj.Key, err)
		}
		replayed++
	}
	log.Printf("r2poller: replayed %d object(s) from failed/ -> pending/", replayed)
	return replayed, nil
}

// Helper for mock/adapter implementations that read an io.Reader into bytes.
func ReadAll(r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeCopySource builds the URL-escaped S3 CopySource value for bucket/key.
func EncodeCopySource(bucket, key string) string {
	return bucket + "/" + url.PathEscape(key)
}
