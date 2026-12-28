package crypto

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestTSWorkerToGoInterop(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available in PATH")
	}

	scriptPath := filepath.Clean(filepath.Join("..", "..", "..", "tests", "interop", "encrypt.mjs"))
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("interop script not found at %s: %v", scriptPath, err)
	}

	outDir := t.TempDir()
	cmd := exec.Command("node", scriptPath, outDir)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node interop script failed: %v\noutput: %s", err, string(output))
	}

	privPEM, err := os.ReadFile(filepath.Join(outDir, "private.pem"))
	if err != nil {
		t.Fatalf("read private.pem: %v", err)
	}
	block, _ := pem.Decode(privPEM)
	if block == nil {
		t.Fatal("failed to decode private.pem")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	priv, ok := parsedKey.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *rsa.PrivateKey, got %T", parsedKey)
	}

	wantRaw, err := os.ReadFile(filepath.Join(outDir, "message.eml"))
	if err != nil {
		t.Fatalf("read message.eml: %v", err)
	}
	enc, err := os.ReadFile(filepath.Join(outDir, "message.enc"))
	if err != nil {
		t.Fatalf("read message.enc: %v", err)
	}
	metaBytes, err := os.ReadFile(filepath.Join(outDir, "meta.json"))
	if err != nil {
		t.Fatalf("read meta.json: %v", err)
	}
	var wantMeta Metadata
	if err := json.Unmarshal(metaBytes, &wantMeta); err != nil {
		t.Fatalf("unmarshal meta.json: %v", err)
	}

	gotMeta, gotRaw, err := DecryptEnvelope(priv, enc)
	if err != nil {
		t.Fatalf("DecryptEnvelope failed on TS-encrypted payload: %v", err)
	}
	if *gotMeta != wantMeta {
		t.Fatalf("metadata mismatch: got %+v, want %+v", *gotMeta, wantMeta)
	}
	if !bytes.Equal(gotRaw, wantRaw) {
		t.Fatalf("raw email byte mismatch: got %d bytes, want %d bytes", len(gotRaw), len(wantRaw))
	}
}
