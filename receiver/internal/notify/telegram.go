package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/configstore"
)

// Notifier sends critical operational alerts without leaking message content.
type Notifier interface {
	Notify(ctx context.Context, eventKey, title, detail string) (bool, error)
}

// TelegramNotifier sends throttled alerts via the Telegram Bot API using live
// configuration loaded from configstore.
type TelegramNotifier struct {
	cfgStore   *configstore.ConfigStore
	httpClient *http.Client
	nowFn      func() time.Time

	mu       sync.Mutex
	lastSent map[string]time.Time
}

// NewTelegramNotifier constructs a TelegramNotifier.
func NewTelegramNotifier(cfgStore *configstore.ConfigStore, hc *http.Client) *TelegramNotifier {
	if hc == nil {
		hc = &http.Client{Timeout: 8 * time.Second}
	}
	return &TelegramNotifier{
		cfgStore:   cfgStore,
		httpClient: hc,
		nowFn:      time.Now,
		lastSent:   make(map[string]time.Time),
	}
}

// Notify sends a Telegram alert if enabled and outside the per-event cooldown window.
// Returns (true, nil) when a message was actually sent.
func (t *TelegramNotifier) Notify(ctx context.Context, eventKey, title, detail string) (bool, error) {
	cfg, err := t.cfgStore.GetTelegram()
	if err != nil {
		return false, err
	}
	if !cfg.Enabled || cfg.BotToken == "" || cfg.ChatID == "" {
		return false, nil
	}

	now := t.nowFn()
	cooldown := time.Duration(cfg.CooldownMinutes) * time.Minute
	if cooldown <= 0 {
		cooldown = 30 * time.Minute
	}

	t.mu.Lock()
	if prev, ok := t.lastSent[eventKey]; ok && now.Sub(prev) < cooldown {
		t.mu.Unlock()
		return false, nil
	}
	t.lastSent[eventKey] = now
	t.mu.Unlock()

	text := fmt.Sprintf("[cf-mail-deaddrop] %s\nKey: %s\nTime: %s\nDetail: %s",
		title, eventKey, now.UTC().Format(time.RFC3339), detail)
	if err := t.sendRaw(ctx, cfg, text); err != nil {
		// Roll back cooldown stamp on transport failure so a subsequent alert can retry.
		t.mu.Lock()
		delete(t.lastSent, eventKey)
		t.mu.Unlock()
		return false, err
	}
	return true, nil
}

// SendTest immediately sends a test message bypassing cooldown throttling.
func (t *TelegramNotifier) SendTest(ctx context.Context, cfg configstore.TelegramConfig) error {
	if cfg.BotToken == "" || cfg.ChatID == "" {
		return errors.New("telegram: bot_token and chat_id are required")
	}
	text := fmt.Sprintf("[cf-mail-deaddrop] Telegram 告警通道测试成功\nTime: %s",
		t.nowFn().UTC().Format(time.RFC3339))
	return t.sendRaw(ctx, cfg, text)
}

func (t *TelegramNotifier) sendRaw(ctx context.Context, cfg configstore.TelegramConfig, text string) error {
	base := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if base == "" {
		base = "https://api.telegram.org"
	}
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", base, cfg.BotToken)
	payload, err := json.Marshal(map[string]any{
		"chat_id":                  cfg.ChatID,
		"text":                     text,
		"disable_web_page_preview": true,
	})
	if err != nil {
		return fmt.Errorf("telegram: marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("telegram: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("telegram: send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram: API returned HTTP %d", resp.StatusCode)
	}
	return nil
}
