package notify

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/configstore"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTelegramEncryptRedactCooldownAndThreshold(t *testing.T) {
	dir := t.TempDir()
	cs, err := configstore.LoadOrInit(dir, sha256.Sum256([]byte("tg-key")), func(string) string { return "" })
	if err != nil {
		t.Fatalf("configstore: %v", err)
	}

	const secretToken = "123456:ABC-SECRET-TELEGRAM-TOKEN"
	_, err = cs.UpdateTelegram(configstore.TelegramConfigUpdate{
		Enabled:            true,
		BotToken:           secretToken,
		ChatID:             "-100123456",
		APIBaseURL:         "https://tg.mock",
		CooldownMinutes:    30,
		ChannelDownMinutes: 30,
	})
	if err != nil {
		t.Fatalf("UpdateTelegram: %v", err)
	}

	// 1. Token must be encrypted on disk and redacted in GET view
	rawCfg, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if strings.Contains(string(rawCfg), secretToken) {
		t.Fatal("config.json must NOT store plaintext Telegram bot token")
	}
	view := cs.GetTelegramView()
	viewJSON, _ := json.Marshal(view)
	if !view.HasBotToken || strings.Contains(string(viewJSON), secretToken) {
		t.Fatalf("GetTelegramView leaked token or missing has_bot_token: %s", viewJSON)
	}

	// Empty update preserves encrypted token
	_, err = cs.UpdateTelegram(configstore.TelegramConfigUpdate{
		Enabled:            true,
		BotToken:           "",
		ChatID:             "-100123456",
		APIBaseURL:         "https://tg.mock",
		CooldownMinutes:    30,
		ChannelDownMinutes: 30,
	})
	if err != nil {
		t.Fatalf("UpdateTelegram empty token: %v", err)
	}
	full, _ := cs.GetTelegram()
	if full.BotToken != secretToken {
		t.Fatalf("empty token update did not preserve bot token")
	}

	// 2. Cooldown throttling: 5 rapid calls send strictly 1 alert
	var sentCount atomic.Int64
	var lastText string
	hc := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			sentCount.Add(1)
			b, _ := io.ReadAll(r.Body)
			var payload struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(b, &payload)
			lastText = payload.Text
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		}),
	}

	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	n := NewTelegramNotifier(cs, hc)
	n.nowFn = func() time.Time { return now }

	for i := 0; i < 5; i++ {
		_, err := n.Notify(context.Background(), "decrypt-fail:id-1", "解密失败", "invalid magic")
		if err != nil {
			t.Fatalf("Notify %d: %v", i, err)
		}
	}
	if sentCount.Load() != 1 {
		t.Fatalf("expected cooldown to throttle 5 alerts to 1, got %d", sentCount.Load())
	}
	if !strings.Contains(lastText, "解密失败") || !strings.Contains(lastText, "id-1") {
		t.Fatalf("unexpected alert text: %q", lastText)
	}

	// 3. Channel down threshold: below 30m does NOT alert; at 31m alerts once
	m := NewChannelMonitor(cs, n)
	m.nowFn = func() time.Time { return now }
	sent, err := m.ReportFailure(context.Background(), "r2", "network timeout")
	if err != nil || sent {
		t.Fatalf("first failure should not alert: sent=%v err=%v", sent, err)
	}
	now = now.Add(20 * time.Minute)
	sent, err = m.ReportFailure(context.Background(), "r2", "network timeout")
	if err != nil || sent {
		t.Fatalf("20m failure should not alert yet: sent=%v err=%v", sent, err)
	}
	now = now.Add(11 * time.Minute)
	sent, err = m.ReportFailure(context.Background(), "r2", "network timeout")
	if err != nil || !sent {
		t.Fatalf("31m failure must trigger alert: sent=%v err=%v", sent, err)
	}
	if sentCount.Load() != 2 {
		t.Fatalf("expected total 2 sent alerts, got %d", sentCount.Load())
	}

	// 4. Failure isolation: Telegram 500 returns error cleanly without panic
	errHC := &http.Client{
		Transport: rtFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Body:       io.NopCloser(strings.NewReader("oops")),
			}, nil
		}),
	}
	nErr := NewTelegramNotifier(cs, errHC)
	if err := nErr.SendTest(context.Background(), full); err == nil {
		t.Fatal("expected error when Telegram API returns 500")
	}
}
