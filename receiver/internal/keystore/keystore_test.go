package keystore

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/crypto"
)

func TestKeyStoreLoadOrInit(t *testing.T) {
	dir := t.TempDir()

	ks, created, err := LoadOrInit(dir)
	if err != nil {
		t.Fatalf("LoadOrInit (first): %v", err)
	}
	if !created {
		t.Fatal("expected created=true on first init")
	}
	if ks.PrivateKey().N.BitLen() != 4096 {
		t.Fatalf("expected RSA-4096, got %d", ks.PrivateKey().N.BitLen())
	}
	if !strings.Contains(ks.PublicKeyPEM(), "BEGIN PUBLIC KEY") {
		t.Fatal("public key PEM must be SPKI PUBLIC KEY format")
	}

	// Verify strict file permissions
	privInfo, err := os.Stat(filepath.Join(dir, "keys", "private.pem"))
	if err != nil {
		t.Fatalf("stat private.pem: %v", err)
	}
	if perm := privInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("private.pem perm = %o, want 0600", perm)
	}
	pubInfo, err := os.Stat(filepath.Join(dir, "keys", "public.pem"))
	if err != nil {
		t.Fatalf("stat public.pem: %v", err)
	}
	if perm := pubInfo.Mode().Perm(); perm != 0o644 {
		t.Fatalf("public.pem perm = %o, want 0644", perm)
	}

	// Second load must reuse existing keypair
	ks2, created2, err := LoadOrInit(dir)
	if err != nil {
		t.Fatalf("LoadOrInit (second): %v", err)
	}
	if created2 {
		t.Fatal("expected created=false on second init")
	}
	if ks2.PublicKeyPEM() != ks.PublicKeyPEM() {
		t.Fatal("public key changed across reload")
	}
	if ks2.DeriveConfigKey() != ks.DeriveConfigKey() {
		t.Fatal("derived config key changed across reload")
	}

	// Verify key works with MRL1 envelope round-trip
	raw := make([]byte, 128)
	_, _ = rand.Read(raw)
	enc, err := crypto.EncryptEnvelope(&ks.PrivateKey().PublicKey, crypto.Metadata{ID: "ks-1"}, raw)
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}
	if _, got, err := crypto.DecryptEnvelope(ks2.PrivateKey(), enc); err != nil || string(got) != string(raw) {
		t.Fatalf("DecryptEnvelope after reload failed: %v", err)
	}
}
