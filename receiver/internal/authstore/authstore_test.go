package authstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestAuthStoreFirstInitAndReload(t *testing.T) {
	dir := t.TempDir()

	store, initCreds, err := LoadOrInit(dir)
	if err != nil {
		t.Fatalf("LoadOrInit first: %v", err)
	}
	if initCreds == nil {
		t.Fatal("expected non-nil initial credentials on first run")
	}
	if len(initCreds.AdminPassword) < 20 {
		t.Fatalf("initial admin password too short: %d", len(initCreds.AdminPassword))
	}
	if len(initCreds.WakeSecret) != 64 {
		t.Fatalf("expected 64-hex wake secret, got len %d", len(initCreds.WakeSecret))
	}

	// Verify file mode 0600 and ZERO plaintext persistence
	authPath := filepath.Join(dir, "auth.json")
	info, err := os.Stat(authPath)
	if err != nil {
		t.Fatalf("stat auth.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("auth.json perm = %o, want 0600", info.Mode().Perm())
	}
	rawBytes, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("read auth.json: %v", err)
	}
	raw := string(rawBytes)
	if strings.Contains(raw, initCreds.AdminPassword) {
		t.Fatal("auth.json must NOT contain plaintext admin password")
	}
	if strings.Contains(raw, initCreds.WakeSecret) {
		t.Fatal("auth.json must NOT contain plaintext wake secret")
	}

	// Verify bcrypt cost == 12
	cost, err := bcrypt.Cost([]byte(store.data.AdminPasswordHash))
	if err != nil || cost != BcryptCost {
		t.Fatalf("bcrypt cost = %d (err=%v), want %d", cost, err, BcryptCost)
	}

	// Verify initial auth works
	if !store.VerifyAdmin(initCreds.AdminUser, initCreds.AdminPassword) {
		t.Fatal("expected initial admin credentials to verify")
	}
	if store.VerifyAdmin(initCreds.AdminUser, "wrong-password") {
		t.Fatal("wrong password should fail")
	}
	if !store.VerifyWakeSecret(initCreds.WakeSecret) {
		t.Fatal("expected initial wake secret to verify")
	}
	if store.VerifyWakeSecret("wrong-secret") {
		t.Fatal("wrong wake secret should fail")
	}

	// Second boot must NOT return plaintext credentials
	store2, initCreds2, err := LoadOrInit(dir)
	if err != nil {
		t.Fatalf("LoadOrInit second: %v", err)
	}
	if initCreds2 != nil {
		t.Fatal("second startup must NOT return initial credentials")
	}
	if !store2.VerifyAdmin(initCreds.AdminUser, initCreds.AdminPassword) {
		t.Fatal("reloaded store must verify existing admin password")
	}
	if !store2.VerifyWakeSecret(initCreds.WakeSecret) {
		t.Fatal("reloaded store must verify existing wake secret")
	}
}

func TestAuthStoreHotRotateAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	store, initCreds, err := LoadOrInit(dir)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}

	// Reject wrong current password
	if _, _, err := store.RegenerateWakeSecret("bad-pass"); !errors.Is(err, ErrInvalidCurrentPassword) {
		t.Fatalf("expected ErrInvalidCurrentPassword, got %v", err)
	}
	if err := store.UpdateAdmin("bad-pass", "newuser", "new-strong-password-123"); !errors.Is(err, ErrInvalidCurrentPassword) {
		t.Fatalf("expected ErrInvalidCurrentPassword, got %v", err)
	}

	// Concurrent reads during wake secret rotation (-race)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = store.VerifyWakeSecret(initCreds.WakeSecret)
					_ = store.Status()
				}
			}
		}()
	}

	newSecret, _, err := store.RegenerateWakeSecret(initCreds.AdminPassword)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatalf("RegenerateWakeSecret: %v", err)
	}
	if store.VerifyWakeSecret(initCreds.WakeSecret) {
		t.Fatal("old wake secret must be invalidated immediately")
	}
	if !store.VerifyWakeSecret(newSecret) {
		t.Fatal("new wake secret must verify immediately")
	}

	raw, _ := os.ReadFile(filepath.Join(dir, "auth.json"))
	if strings.Contains(string(raw), newSecret) {
		t.Fatal("auth.json must NOT contain rotated plaintext wake secret")
	}

	// Update admin user + password
	newPass := "BrandNewSuperSecure#2026"
	if err := store.UpdateAdmin(initCreds.AdminPassword, "operator", newPass); err != nil {
		t.Fatalf("UpdateAdmin: %v", err)
	}
	if store.VerifyAdmin(initCreds.AdminUser, initCreds.AdminPassword) {
		t.Fatal("old admin credentials must be invalidated")
	}
	if !store.VerifyAdmin("operator", newPass) {
		t.Fatal("new admin credentials must verify")
	}
}
