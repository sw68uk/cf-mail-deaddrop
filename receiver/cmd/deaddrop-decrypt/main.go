package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/crypto"
)

func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM private key in %s", path)
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("private key is not RSA")
		}
		return rsaKey, nil
	}
	if rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return rsaKey, nil
	}
	return nil, fmt.Errorf("failed to parse RSA private key (expected PKCS#8 or PKCS#1)")
}

func main() {
	keyPath := flag.String("key", "", "Path to RSA private.pem file (required)")
	inPath := flag.String("in", "", "Path to encrypted .enc (MRL1) file (required)")
	outPath := flag.String("out", "", "Output .eml file path (omit to write raw bytes to stdout)")
	flag.Parse()

	if *keyPath == "" || *inPath == "" {
		fmt.Fprintf(os.Stderr, "usage: deaddrop-decrypt -key private.pem -in message.enc [-out message.eml]\n")
		os.Exit(2)
	}

	priv, err := loadPrivateKey(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	rawEnc, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: read encrypted file: %v\n", err)
		os.Exit(1)
	}

	meta, rawEmail, err := crypto.DecryptEnvelope(priv, rawEnc)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: decrypt failed: %v\n", err)
		os.Exit(1)
	}

	tsStr := time.UnixMilli(meta.TS).UTC().Format(time.RFC3339)
	fmt.Fprintf(os.Stderr, "id=%s from=%s to=%s ts=%s size=%dB\n", meta.ID, meta.From, meta.To, tsStr, len(rawEmail))

	if *outPath != "" {
		if err := os.WriteFile(*outPath, rawEmail, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "error: write output: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", *outPath)
		return
	}

	if _, err := os.Stdout.Write(rawEmail); err != nil {
		fmt.Fprintf(os.Stderr, "error: write stdout: %v\n", err)
		os.Exit(1)
	}
}
