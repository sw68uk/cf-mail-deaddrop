package pipeline

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/crypto"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/lmtp"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/store"
)

const (
	ChannelR2        = "r2"
	ChannelIMAP      = "imap"
	ChannelIMAPPlain = "imap-plain"
)

// Deliverer abstracts the LMTP client for testing.
type Deliverer interface {
	Deliver(ctx context.Context, from, to string, rawMessage []byte) error
}

// Result describes the outcome of processing one message through the pipeline.
type Result struct {
	ID        string
	Channel   string
	Duplicate bool
	TempErr   bool
	PermErr   bool
	LatencyMS int64
	Err       error
}

// AlertReporter receives critical operational errors and channel health updates.
// Satisfied directly by *notify.ChannelMonitor. Values must never contain email bodies.
type AlertReporter interface {
	ReportCritical(ctx context.Context, eventKey, title, detail string) (bool, error)
	ReportFailure(ctx context.Context, channel, detail string) (bool, error)
	ReportSuccess(channel string)
}

// Pipeline decrypts, deduplicates, prepends relay headers (DKIM-safe), and delivers via LMTP.
type Pipeline struct {
	priv        *rsa.PrivateKey
	store       *store.Store
	lmtp        Deliverer
	reporter    AlertReporter
	minInterval time.Duration
	rateMu      sync.Mutex
	lastDeliver time.Time
}

// SetMinInterval sets the minimum interval between consecutive LMTP deliveries
// to avoid triggering rate limits on the local mail server during backlog bursts.
// Duplicates skip the rate limiter. Zero or negative disables throttling.
func (p *Pipeline) SetMinInterval(d time.Duration) {
	p.rateMu.Lock()
	p.minInterval = d
	p.rateMu.Unlock()
}

func (p *Pipeline) waitRateLimit(ctx context.Context) error {
	p.rateMu.Lock()
	interval := p.minInterval
	if interval <= 0 {
		p.rateMu.Unlock()
		return nil
	}
	now := time.Now()
	var wait time.Duration
	if !p.lastDeliver.IsZero() {
		next := p.lastDeliver.Add(interval)
		if next.After(now) {
			wait = next.Sub(now)
			p.lastDeliver = next
		} else {
			p.lastDeliver = now
		}
	} else {
		p.lastDeliver = now
	}
	p.rateMu.Unlock()

	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// SetAlertReporter attaches an optional AlertReporter for Telegram notifications.
func (p *Pipeline) SetAlertReporter(r AlertReporter) {
	p.reporter = r
}

// New constructs a Pipeline instance.
func New(priv *rsa.PrivateKey, st *store.Store, deliverer Deliverer) *Pipeline {
	return &Pipeline{
		priv:  priv,
		store: st,
		lmtp:  deliverer,
	}
}

// PrependRelayHeaders prepends X-Relay-Channel and X-Relay-ID directly onto the
// raw email bytes using CRLF line endings without parsing or re-encoding the body.
// CR/LF characters are stripped from header values to prevent header injection.
func PrependRelayHeaders(rawEmail []byte, channel, uniqueID string) []byte {
	safeChannel := stripCRLF(channel)
	safeID := stripCRLF(uniqueID)
	prefix := fmt.Sprintf("X-Relay-Channel: %s\r\nX-Relay-ID: %s\r\n", safeChannel, safeID)
	out := make([]byte, len(prefix)+len(rawEmail))
	copy(out, prefix)
	copy(out[len(prefix):], rawEmail)
	return out
}

func stripCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	return strings.ReplaceAll(s, "\n", "")
}

// ProcessEncrypted decrypts an MRL1 .enc payload, checks SQLite deduplication,
// prepends relay headers, and delivers via LMTP.
func (p *Pipeline) ProcessEncrypted(ctx context.Context, channel string, rawEnc []byte) Result {
	start := time.Now()
	meta, rawEmail, err := crypto.DecryptEnvelope(p.priv, rawEnc)
	if err != nil {
		sum := sha256.Sum256(rawEnc)
		fallbackID := "decrypt-err-" + hex.EncodeToString(sum[:8])
		latency := time.Since(start).Milliseconds()
		log.Printf("pipeline: decrypt failed channel=%s id=%s err=%v", channel, fallbackID, err)
		if p.reporter != nil {
			_, _ = p.reporter.ReportCritical(ctx, "decrypt-fail:"+fallbackID, "密文解密失败", fmt.Sprintf("channel=%s id=%s err=%v", channel, fallbackID, err))
		}
		_ = p.store.Record(store.Entry{
			ID:        fallbackID,
			Channel:   channel,
			Status:    store.StatusFailed,
			LatencyMS: latency,
			Error:     err.Error(),
		})
		return Result{
			ID:        fallbackID,
			Channel:   channel,
			PermErr:   true,
			LatencyMS: latency,
			Err:       err,
		}
	}

	return p.deliverWithDedup(ctx, channel, meta.ID, meta.From, meta.To, rawEmail, start)
}

// ProcessPlain handles an unencrypted email for the imap-plain channel:
// skips decryption, derives unique_id from Message-ID (or SHA-256 of raw bytes),
// and runs the shared deduplication + header prepend + LMTP flow.
func (p *Pipeline) ProcessPlain(ctx context.Context, rawEmail []byte, envelopeTo string) Result {
	start := time.Now()
	uniqueID := derivePlainID(rawEmail)
	from, to := extractPlainEnvelope(rawEmail, envelopeTo)
	return p.deliverWithDedup(ctx, ChannelIMAPPlain, uniqueID, from, to, rawEmail, start)
}

func (p *Pipeline) deliverWithDedup(ctx context.Context, channel, id, from, to string, rawEmail []byte, start time.Time) Result {
	delivered, err := p.store.IsDelivered(id)
	if err != nil {
		return Result{
			ID:        id,
			Channel:   channel,
			TempErr:   true,
			LatencyMS: time.Since(start).Milliseconds(),
			Err:       err,
		}
	}
	if delivered {
		log.Printf("pipeline: duplicate skipped channel=%s id=%s", channel, id)
		return Result{
			ID:        id,
			Channel:   channel,
			Duplicate: true,
			LatencyMS: time.Since(start).Milliseconds(),
		}
	}

	if err := p.waitRateLimit(ctx); err != nil {
		return Result{
			ID:        id,
			Channel:   channel,
			TempErr:   true,
			LatencyMS: time.Since(start).Milliseconds(),
			Err:       err,
		}
	}

	payload := PrependRelayHeaders(rawEmail, channel, id)
	err = p.lmtp.Deliver(ctx, from, to, payload)
	latency := time.Since(start).Milliseconds()

	if err == nil {
		if p.reporter != nil {
			p.reporter.ReportSuccess("lmtp")
		}
		log.Printf("pipeline: delivered channel=%s id=%s latency=%dms", channel, id, latency)
		_ = p.store.Record(store.Entry{
			ID:        id,
			Channel:   channel,
			Status:    store.StatusDelivered,
			LatencyMS: latency,
		})
		return Result{
			ID:        id,
			Channel:   channel,
			LatencyMS: latency,
		}
	}

	if lmtp.IsPermError(err) {
		log.Printf("pipeline: permanent LMTP error channel=%s id=%s latency=%dms err=%v", channel, id, latency, err)
		if p.reporter != nil {
			_, _ = p.reporter.ReportCritical(ctx, "lmtp-perm:"+id, "LMTP 永久拒收 (5xx)", fmt.Sprintf("channel=%s id=%s err=%v", channel, id, err))
		}
		_ = p.store.Record(store.Entry{
			ID:        id,
			Channel:   channel,
			Status:    store.StatusFailed,
			LatencyMS: latency,
			Error:     err.Error(),
		})
		return Result{
			ID:        id,
			Channel:   channel,
			PermErr:   true,
			LatencyMS: latency,
			Err:       err,
		}
	}

	log.Printf("pipeline: transient LMTP error channel=%s id=%s latency=%dms err=%v", channel, id, latency, err)
	if p.reporter != nil {
		_, _ = p.reporter.ReportFailure(ctx, "lmtp", err.Error())
	}
	return Result{
		ID:        id,
		Channel:   channel,
		TempErr:   true,
		LatencyMS: latency,
		Err:       err,
	}
}

func derivePlainID(rawEmail []byte) string {
	if msg, err := mail.ReadMessage(bytes.NewReader(rawEmail)); err == nil {
		mid := strings.TrimSpace(msg.Header.Get("Message-ID"))
		mid = strings.TrimPrefix(mid, "<")
		mid = strings.TrimSuffix(mid, ">")
		if mid != "" {
			return mid
		}
	}
	sum := sha256.Sum256(rawEmail)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func extractPlainEnvelope(rawEmail []byte, fallbackTo string) (from, to string) {
	msg, err := mail.ReadMessage(bytes.NewReader(rawEmail))
	if err == nil {
		if f := msg.Header.Get("From"); f != "" {
			if addr, err := mail.ParseAddress(f); err == nil {
				from = addr.Address
			}
		}
		if fallbackTo != "" {
			to = strings.TrimSpace(fallbackTo)
		} else if dt := strings.TrimSpace(msg.Header.Get("Delivered-To")); dt != "" {
			if addr, err := mail.ParseAddress(dt); err == nil {
				to = addr.Address
			} else {
				to = dt
			}
		} else if list, err := msg.Header.AddressList("To"); err == nil && len(list) > 0 {
			to = list[0].Address
		}
	} else if fallbackTo != "" {
		to = strings.TrimSpace(fallbackTo)
	}
	return from, to
}
