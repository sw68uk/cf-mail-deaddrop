package configstore

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConfigStoreEncryptPersistAndReload(t *testing.T) {
	dir := t.TempDir()
	key := sha256.Sum256([]byte("test-private-pem-material"))

	envMap := map[string]string{
		"IMAP_ENABLED":               "true",
		"IMAP_HOST":                  "imap.example.com",
		"IMAP_PORT":                  "993",
		"IMAP_USERNAME":              "relay@example.com",
		"IMAP_PASSWORD":              "SUPER-SECRET-IMAP-PASS",
		"IMAP_POLL_INTERVAL_SECONDS": "45",
		"IMAP_IDLE_ENABLED":          "true",
		"IMAP_FOLDERS":               "INBOX, Spam",
		"IMAP_POST_ACTION":           "move",
		"IMAP_ARCHIVE_FOLDER":        "Processed",
	}

	cs, err := LoadOrInit(dir, key, func(k string) string { return envMap[k] })
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}

	cfgPath := filepath.Join(dir, "config.json")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat config.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config.json perm = %o, want 0600", info.Mode().Perm())
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	if strings.Contains(string(raw), "SUPER-SECRET-IMAP-PASS") {
		t.Fatal("config.json must NOT contain plaintext IMAP password")
	}

	view := cs.GetIMAPView()
	viewJSON, _ := json.Marshal(view)
	if strings.Contains(string(viewJSON), "SUPER-SECRET-IMAP-PASS") {
		t.Fatal("GetIMAPView must NOT expose plaintext password")
	}
	if !view.HasPassword || !view.IdleEnabled || view.PostAction != PostActionMove {
		t.Fatalf("unexpected view: %+v", view)
	}

	full, err := cs.GetIMAP()
	if err != nil {
		t.Fatalf("GetIMAP: %v", err)
	}
	if full.Password != "SUPER-SECRET-IMAP-PASS" {
		t.Fatalf("decrypted password mismatch: got %q", full.Password)
	}

	// Updating with empty password must preserve existing encrypted password and notify reloadCh
	_, err = cs.UpdateIMAP(IMAPConfigUpdate{
		Enabled:             true,
		Host:                "imap2.example.com",
		Port:                993,
		Username:            "relay@example.com",
		Password:            "",
		PollIntervalSeconds: 30,
		IdleEnabled:         false,
		Folders:             []string{"INBOX"},
		MarkRead:            true,
		PostAction:          PostActionKeep,
		ArchiveFolder:       "Archive",
	})
	if err != nil {
		t.Fatalf("UpdateIMAP: %v", err)
	}

	select {
	case <-cs.ReloadChan():
	case <-time.After(time.Second):
		t.Fatal("expected reload notification after UpdateIMAP")
	}

	// Reload from disk and verify persistence + preserved password
	cs2, err := LoadOrInit(dir, key, func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadOrInit reload: %v", err)
	}
	full2, err := cs2.GetIMAP()
	if err != nil {
		t.Fatalf("GetIMAP reload: %v", err)
	}
	if full2.Host != "imap2.example.com" || full2.IdleEnabled || full2.PostAction != PostActionKeep {
		t.Fatalf("reloaded config mismatch: %+v", full2)
	}
	if full2.Password != "SUPER-SECRET-IMAP-PASS" {
		t.Fatalf("empty password update did not preserve password: got %q", full2.Password)
	}
}

func TestConfigStoreConcurrency(t *testing.T) {
	dir := t.TempDir()
	key := sha256.Sum256([]byte("test-key"))
	cs, err := LoadOrInit(dir, key, func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = cs.UpdateIMAP(IMAPConfigUpdate{
					Enabled:             j%2 == 0,
					Host:                "imap.example.com",
					Port:                993,
					Password:            "pw",
					PollIntervalSeconds: 60,
					IdleEnabled:         j%2 == 1,
					PostAction:          PostActionDelete,
				})
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = cs.GetIMAPView()
				_, _ = cs.GetIMAP()
			}
		}()
	}
	wg.Wait()
}
