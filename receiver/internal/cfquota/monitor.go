package cfquota

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/notify"
)

// Monitor periodically refreshes Cloudflare quota snapshots and sends one alert
// per metric per period (day/month) when usage reaches WarnThresholdPercent.
type Monitor struct {
	client               *Client
	notifier             notify.Notifier
	interval             time.Duration
	warnThresholdPercent float64
	nowFn                func() time.Time

	mu      sync.RWMutex
	latest  UsageSnapshot
	alerted map[string]bool
}

// NewMonitor constructs a Monitor with sensible defaults (60m interval, 80% threshold).
func NewMonitor(client *Client, notifier notify.Notifier, interval time.Duration, warnThresholdPercent float64) *Monitor {
	if interval <= 0 {
		interval = time.Hour
	}
	if warnThresholdPercent <= 0 || warnThresholdPercent > 100 {
		warnThresholdPercent = 80
	}
	return &Monitor{
		client:               client,
		notifier:             notifier,
		interval:             interval,
		warnThresholdPercent: warnThresholdPercent,
		nowFn:                time.Now,
		latest:               UsageSnapshot{Configured: client.Configured()},
		alerted:              make(map[string]bool),
	}
}

// Latest returns the most recently collected UsageSnapshot.
func (m *Monitor) Latest() UsageSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.latest
}

// CheckOnce fetches the latest snapshot and fires threshold alerts when exceeded.
func (m *Monitor) CheckOnce(ctx context.Context) (UsageSnapshot, error) {
	if !m.client.Configured() {
		snap := UsageSnapshot{Configured: false}
		m.mu.Lock()
		m.latest = snap
		m.mu.Unlock()
		return snap, nil
	}

	snap, err := m.client.Fetch(ctx, m.nowFn())
	m.mu.Lock()
	m.latest = snap
	m.mu.Unlock()
	if err != nil {
		log.Printf("cfquota: fetch failed: %v", err)
		return snap, err
	}

	if m.notifier != nil {
		for _, metric := range snap.Metrics {
			if metric.Percent < m.warnThresholdPercent {
				continue
			}
			key := fmt.Sprintf("cf-quota:%s:%s", metric.Name, metric.Period)
			m.mu.Lock()
			already := m.alerted[key]
			if !already {
				m.alerted[key] = true
			}
			m.mu.Unlock()
			if already {
				continue
			}
			_, _ = m.notifier.Notify(
				ctx,
				key,
				fmt.Sprintf("Cloudflare 额度预警: %s", metric.Name),
				fmt.Sprintf("当前已用 %d / %d (%.1f%%)，阈值 %.0f%%", metric.Used, metric.Limit, metric.Percent, m.warnThresholdPercent),
			)
		}
	}
	return snap, nil
}

// Run polls Cloudflare quota immediately on startup and periodically until ctx is cancelled.
func (m *Monitor) Run(ctx context.Context) {
	if !m.client.Configured() {
		return
	}
	_, _ = m.CheckOnce(ctx)
	t := time.NewTicker(m.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = m.CheckOnce(ctx)
		}
	}
}
