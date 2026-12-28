package keystore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/fsutil"
)

const (
	// DefaultKeyBits is the RSA modulus size generated on first run.
	DefaultKeyBits = 4096
)

// KeyStore manages the receiver's RSA-4096 key pair under DATA_DIR/keys/.
type KeyStore struct {
	privatePath string
	publicPath  string
	privateKey  *rsa.PrivateKey
	privatePEM  []byte
	publicPEM   []byte
	configKey   [32]byte
}

// LoadOrInit loads DATA_DIR/keys/private.pem and public.pem if present, or
// generates a fresh RSA-4096 key pair (private: 0600, public: 0644).
// The returned boolean is true only when a new key pair was generated.
func LoadOrInit(dataDir string) (*KeyStore, bool, error) {
	keysDir := filepath.Join(dataDir, "keys")
	privPath := filepath.Join(keysDir, "private.pem")
	pubPath := filepath.Join(keysDir, "public.pem")

	privExists := fileExists(privPath)
	pubExists := fileExists(pubPath)

	if privExists && pubExists {
		ks, err := loadExisting(privPath, pubPath)
		return ks, false, err
	}

	if privExists != pubExists {
		return nil, false, fmt.Errorf("keystore: inconsistent key state (private=%v, public=%v) in %s", privExists, pubExists, keysDir)
	}

	ks, err := generateAndSave(keysDir, privPath, pubPath, DefaultKeyBits)
	return ks, true, err
}

func generateAndSave(keysDir, privPath, pubPath string, bits int) (*KeyStore, error) {
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return nil, fmt.Errorf("keystore: mkdir %s: %w", keysDir, err)
	}

	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("keystore: generate RSA-%d key: %w", bits, err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("keystore: marshal private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})

	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("keystore: marshal public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	if err := fsutil.WriteFileAtomic(privPath, privPEM, 0o600); err != nil {
		return nil, fmt.Errorf("keystore: write private.pem: %w", err)
	}
	if err := fsutil.WriteFileAtomic(pubPath, pubPEM, 0o644); err != nil {
		return nil, fmt.Errorf("keystore: write public.pem: %w", err)
	}

	return &KeyStore{
		privatePath: privPath,
		publicPath:  pubPath,
		privateKey:  priv,
		privatePEM:  privPEM,
		publicPEM:   pubPEM,
		configKey:   sha256.Sum256(privPEM),
	}, nil
}

func loadExisting(privPath, pubPath string) (*KeyStore, error) {
	privPEM, err := os.ReadFile(privPath)
	if err != nil {
		return nil, fmt.Errorf("keystore: read private.pem: %w", err)
	}
	pubPEM, err := os.ReadFile(pubPath)
	if err != nil {
		return nil, fmt.Errorf("keystore: read public.pem: %w", err)
	}

	block, _ := pem.Decode(privPEM)
	if block == nil {
		return nil, errors.New("keystore: invalid private.pem PEM block")
	}

	var priv *rsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("keystore: parse PKCS8 private key: %w", err)
		}
		var ok bool
		priv, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("keystore: unexpected private key type %T", parsed)
		}
	case "RSA PRIVATE KEY":
		var err error
		priv, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("keystore: parse PKCS1 private key: %w", err)
		}
	default:
		return nil, fmt.Errorf("keystore: unsupported private key PEM type %q", block.Type)
	}

	return &KeyStore{
		privatePath: privPath,
		publicPath:  pubPath,
		privateKey:  priv,
		privatePEM:  privPEM,
		publicPEM:   pubPEM,
		configKey:   sha256.Sum256(privPEM),
	}, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (k *KeyStore) PrivatePath() string        { return k.privatePath }
func (k *KeyStore) PublicPath() string         { return k.publicPath }
func (k *KeyStore) PrivateKey() *rsa.PrivateKey { return k.privateKey }
func (k *KeyStore) PublicKeyPEM() string       { return string(k.publicPEM) }

// DeriveConfigKey returns the SHA-256 hash of private.pem bytes for encrypting
// sensitive configuration fields (e.g. IMAP password) at rest.
func (k *KeyStore) DeriveConfigKey() [32]byte { return k.configKey }
