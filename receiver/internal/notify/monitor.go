package notify

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/configstore"
)

// ChannelMonitor tracks consecutive failure durations per channel and emits
// alerts once a channel stays unhealthy longer than channel_down_minutes.
type ChannelMonitor struct {
	cfgStore *configstore.ConfigStore
	notifier Notifier
	nowFn    func() time.Time

	mu        sync.Mutex
	failSince map[string]time.Time
}

// NewChannelMonitor constructs a ChannelMonitor.
func NewChannelMonitor(cfgStore *configstore.ConfigStore, notifier Notifier) *ChannelMonitor {
	return &ChannelMonitor{
		cfgStore:  cfgStore,
		notifier:  notifier,
		nowFn:     time.Now,
		failSince: make(map[string]time.Time),
	}
}

// ReportSuccess clears any active failure streak for channel.
func (m *ChannelMonitor) ReportSuccess(channel string) {
	m.mu.Lock()
	delete(m.failSince, channel)
	m.mu.Unlock()
}

// ReportFailure records a channel failure and notifies once the continuous
// failure duration exceeds channel_down_minutes.
func (m *ChannelMonitor) ReportFailure(ctx context.Context, channel, detail string) (bool, error) {
	if m.notifier == nil {
		return false, nil
	}
	cfg, err := m.cfgStore.GetTelegram()
	if err != nil {
		return false, err
	}
	threshold := time.Duration(cfg.ChannelDownMinutes) * time.Minute
	if threshold <= 0 {
		threshold = 30 * time.Minute
	}

	now := m.nowFn()
	m.mu.Lock()
	since, ok := m.failSince[channel]
	if !ok {
		since = now
		m.failSince[channel] = since
	}
	m.mu.Unlock()

	if now.Sub(since) < threshold {
		return false, nil
	}

	return m.notifier.Notify(
		ctx,
		"channel-down:"+channel,
		fmt.Sprintf("通道 %s 持续异常", channel),
		fmt.Sprintf("已连续失败 %s：%s", now.Sub(since).Truncate(time.Second), detail),
	)
}

// ReportCritical immediately forwards severe errors (e.g., decryption failure,
// object moved to failed/) subject only to the notifier cooldown window.
func (m *ChannelMonitor) ReportCritical(ctx context.Context, eventKey, title, detail string) (bool, error) {
	if m.notifier == nil {
		return false, nil
	}
	return m.notifier.Notify(ctx, eventKey, title, detail)
}
