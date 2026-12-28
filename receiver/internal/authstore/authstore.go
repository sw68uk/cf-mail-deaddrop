package authstore

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/fsutil"
	"golang.org/x/crypto/bcrypt"
)

const (
	// BcryptCost is the required strong bcrypt cost for admin passwords.
	BcryptCost = 12
	// MinPasswordLength is the minimum accepted password length.
	MinPasswordLength = 12
)

var (
	// ErrInvalidCurrentPassword is returned when the caller provides a wrong current password.
	ErrInvalidCurrentPassword = errors.New("authstore: invalid current password")
	// ErrInvalidInput is returned for empty username or overly short password.
	ErrInvalidInput = errors.New("authstore: invalid username or password")
)

type persistedAuth struct {
	AdminUser           string `json:"admin_user"`
	AdminPasswordHash   string `json:"admin_password_hash"`
	WakeSecretSHA256    string `json:"wake_secret_sha256"`
	WakeSecretUpdatedAt string `json:"wake_secret_updated_at"`
}

// InitialCredentials are returned strictly ONCE when auth.json is auto-generated
// on first run. They are never persisted or retained in memory.
type InitialCredentials struct {
	AdminUser     string
	AdminPassword string
	WakeSecret    string
}

// AuthStatus contains non-sensitive authentication metadata for UI display.
type AuthStatus struct {
	AdminUser            string `json:"admin_user"`
	WakeSecretConfigured bool   `json:"wake_secret_configured"`
	WakeSecretUpdatedAt  string `json:"wake_secret_updated_at"`
}

// AuthStore holds ONLY hashed credentials in memory and on disk (mode 0600).
type AuthStore struct {
	mu   sync.RWMutex
	path string
	data persistedAuth
}

// LoadOrInit loads DATA_DIR/auth.json if present, or generates high-entropy
// initial credentials, persists ONLY their hashes (mode 0600), and returns
// the plaintext InitialCredentials once for startup logging.
func LoadOrInit(dataDir string) (*AuthStore, *InitialCredentials, error) {
	path := filepath.Join(dataDir, "auth.json")
	if _, err := os.Stat(path); err == nil {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, fmt.Errorf("authstore: read %s: %w", path, err)
		}
		var data persistedAuth
		if err := json.Unmarshal(raw, &data); err != nil {
			return nil, nil, fmt.Errorf("authstore: parse %s: %w", path, err)
		}
		if data.AdminUser == "" || data.AdminPasswordHash == "" || len(data.WakeSecretSHA256) != 64 {
			return nil, nil, fmt.Errorf("authstore: incomplete auth.json at %s", path)
		}
		return &AuthStore{path: path, data: data}, nil, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("authstore: stat %s: %w", path, err)
	}

	userSuffix, err := randomString("abcdefghijklmnopqrstuvwxyz0123456789", 8)
	if err != nil {
		return nil, nil, fmt.Errorf("authstore: generate admin user: %w", err)
	}
	adminUser := "admin-" + userSuffix

	adminPassword, err := randomString("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_", 24)
	if err != nil {
		return nil, nil, fmt.Errorf("authstore: generate admin password: %w", err)
	}

	wakeSecret, err := generateWakeSecret()
	if err != nil {
		return nil, nil, fmt.Errorf("authstore: generate wake secret: %w", err)
	}

	passHash, err := bcrypt.GenerateFromPassword([]byte(adminPassword), BcryptCost)
	if err != nil {
		return nil, nil, fmt.Errorf("authstore: bcrypt hash: %w", err)
	}

	data := persistedAuth{
		AdminUser:           adminUser,
		AdminPasswordHash:   string(passHash),
		WakeSecretSHA256:    sha256Hex(wakeSecret),
		WakeSecretUpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}

	store := &AuthStore{path: path, data: data}
	if err := store.saveLocked(data); err != nil {
		return nil, nil, err
	}

	return store, &InitialCredentials{
		AdminUser:     adminUser,
		AdminPassword: adminPassword,
		WakeSecret:    wakeSecret,
	}, nil
}

func (s *AuthStore) saveLocked(data persistedAuth) error {
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("authstore: marshal: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := fsutil.WriteFileAtomic(s.path, encoded, 0o600); err != nil {
		return fmt.Errorf("authstore: persist: %w", err)
	}
	return nil
}

// VerifyAdmin validates username and password in constant time against stored hashes.
func (s *AuthStore) VerifyAdmin(user, password string) bool {
	s.mu.RLock()
	expectedUser := s.data.AdminUser
	hash := s.data.AdminPasswordHash
	s.mu.RUnlock()

	userMatch := subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) == 1
	passErr := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return userMatch && passErr == nil
}

// VerifyWakeSecret hashes the candidate secret with SHA-256 and compares it in
// constant time against the stored wake_secret_sha256 digest.
func (s *AuthStore) VerifyWakeSecret(secret string) bool {
	if secret == "" {
		return false
	}
	s.mu.RLock()
	expectedHex := s.data.WakeSecretSHA256
	s.mu.RUnlock()

	gotHex := sha256Hex(secret)
	return subtle.ConstantTimeCompare([]byte(gotHex), []byte(expectedHex)) == 1
}

// UpdateAdmin updates the admin username and/or password after verifying currentPassword.
func (s *AuthStore) UpdateAdmin(currentPassword, newUser, newPassword string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if bcrypt.CompareHashAndPassword([]byte(s.data.AdminPasswordHash), []byte(currentPassword)) != nil {
		return ErrInvalidCurrentPassword
	}

	next := s.data
	trimmedUser := strings.TrimSpace(newUser)
	if trimmedUser != "" {
		next.AdminUser = trimmedUser
	}
	if newPassword != "" {
		if len(newPassword) < MinPasswordLength {
			return fmt.Errorf("%w: password must be at least %d characters", ErrInvalidInput, MinPasswordLength)
		}
		passHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), BcryptCost)
		if err != nil {
			return fmt.Errorf("authstore: bcrypt hash: %w", err)
		}
		next.AdminPasswordHash = string(passHash)
	}

	if next.AdminUser == "" {
		return fmt.Errorf("%w: username cannot be empty", ErrInvalidInput)
	}
	if err := s.saveLocked(next); err != nil {
		return err
	}
	s.data = next
	return nil
}

// RegenerateWakeSecret verifies currentPassword, generates a new 32-byte random
// secret, persists ONLY its SHA-256 hash, swaps memory state atomically, and
// returns the plaintext secret strictly once.
func (s *AuthStore) RegenerateWakeSecret(currentPassword string) (string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if bcrypt.CompareHashAndPassword([]byte(s.data.AdminPasswordHash), []byte(currentPassword)) != nil {
		return "", time.Time{}, ErrInvalidCurrentPassword
	}

	newSecret, err := generateWakeSecret()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("authstore: generate wake secret: %w", err)
	}
	now := time.Now().UTC()
	next := s.data
	next.WakeSecretSHA256 = sha256Hex(newSecret)
	next.WakeSecretUpdatedAt = now.Format(time.RFC3339)

	if err := s.saveLocked(next); err != nil {
		return "", time.Time{}, err
	}
	s.data = next
	return newSecret, now, nil
}

// Status returns non-sensitive auth metadata safe for GET API responses.
func (s *AuthStore) Status() AuthStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return AuthStatus{
		AdminUser:            s.data.AdminUser,
		WakeSecretConfigured: len(s.data.WakeSecretSHA256) == 64,
		WakeSecretUpdatedAt:  s.data.WakeSecretUpdatedAt,
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func generateWakeSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func randomString(alphabet string, length int) (string, error) {
	max := big.NewInt(int64(len(alphabet)))
	out := make([]byte, length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}
