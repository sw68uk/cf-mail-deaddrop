package configstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/fsutil"
)

// PostAction defines what imappoller does after successful delivery or dedup hit.
type PostAction string

const (
	PostActionKeep   PostAction = "keep"
	PostActionDelete PostAction = "delete"
	PostActionMove   PostAction = "move"
)

// IMAPConfig is the full runtime configuration for the fallback IMAP channel,
// including the decrypted password (memory-only, never serialized verbatim).
type IMAPConfig struct {
	Enabled             bool
	Host                string
	Port                int
	Username            string
	Password            string
	PollIntervalSeconds int
	IdleEnabled         bool
	Folders             []string
	AllowedSenders      string
	FetchPlainEmails    bool
	PlainFallbackTo     string
	MarkRead            bool
	PostAction          PostAction
	ArchiveFolder       string
}

// IMAPConfigView is the redacted representation returned by GET Admin APIs.
type IMAPConfigView struct {
	Enabled             bool       `json:"enabled"`
	Host                string     `json:"host"`
	Port                int        `json:"port"`
	Username            string     `json:"username"`
	HasPassword         bool       `json:"has_password"`
	PollIntervalSeconds int        `json:"poll_interval_seconds"`
	IdleEnabled         bool       `json:"idle_enabled"`
	Folders             []string   `json:"folders"`
	AllowedSenders      string     `json:"allowed_senders"`
	FetchPlainEmails    bool       `json:"fetch_plain_emails"`
	PlainFallbackTo     string     `json:"plain_fallback_to"`
	MarkRead            bool       `json:"mark_read"`
	PostAction          PostAction `json:"post_action"`
	ArchiveFolder       string     `json:"archive_folder"`
}

// IMAPConfigUpdate is the payload accepted by PUT /api/config/imap.
// When Password is empty, the existing encrypted password is preserved.
type IMAPConfigUpdate struct {
	Enabled             bool       `json:"enabled"`
	Host                string     `json:"host"`
	Port                int        `json:"port"`
	Username            string     `json:"username"`
	Password            string     `json:"password"`
	PollIntervalSeconds int        `json:"poll_interval_seconds"`
	IdleEnabled         bool       `json:"idle_enabled"`
	Folders             []string   `json:"folders"`
	AllowedSenders      string     `json:"allowed_senders"`
	FetchPlainEmails    bool       `json:"fetch_plain_emails"`
	PlainFallbackTo     string     `json:"plain_fallback_to"`
	MarkRead            bool       `json:"mark_read"`
	PostAction          PostAction `json:"post_action"`
	ArchiveFolder       string     `json:"archive_folder"`
}

type persistedIMAP struct {
	Enabled             bool       `json:"enabled"`
	Host                string     `json:"host"`
	Port                int        `json:"port"`
	Username            string     `json:"username"`
	PasswordEnc         string     `json:"password_enc,omitempty"`
	PollIntervalSeconds int        `json:"poll_interval_seconds"`
	IdleEnabled         bool       `json:"idle_enabled"`
	Folders             []string   `json:"folders"`
	AllowedSenders      string     `json:"allowed_senders"`
	FetchPlainEmails    bool       `json:"fetch_plain_emails"`
	PlainFallbackTo     string     `json:"plain_fallback_to"`
	MarkRead            bool       `json:"mark_read"`
	PostAction          PostAction `json:"post_action"`
	ArchiveFolder       string     `json:"archive_folder"`
}

type persistedConfig struct {
	IMAP     persistedIMAP     `json:"imap"`
	Telegram persistedTelegram `json:"telegram"`
}

// TelegramConfig holds decrypted Telegram Bot alerting settings (memory-only).
type TelegramConfig struct {
	Enabled            bool
	BotToken           string
	ChatID             string
	APIBaseURL         string
	CooldownMinutes    int
	ChannelDownMinutes int
}

// TelegramConfigView is the redacted view returned by GET Admin APIs.
type TelegramConfigView struct {
	Enabled            bool   `json:"enabled"`
	HasBotToken        bool   `json:"has_bot_token"`
	ChatID             string `json:"chat_id"`
	APIBaseURL         string `json:"api_base_url"`
	CooldownMinutes    int    `json:"cooldown_minutes"`
	ChannelDownMinutes int    `json:"channel_down_minutes"`
}

// TelegramConfigUpdate is the payload accepted by PUT /api/config/telegram.
// Empty BotToken preserves the existing encrypted token.
type TelegramConfigUpdate struct {
	Enabled            bool   `json:"enabled"`
	BotToken           string `json:"bot_token"`
	ChatID             string `json:"chat_id"`
	APIBaseURL         string `json:"api_base_url"`
	CooldownMinutes    int    `json:"cooldown_minutes"`
	ChannelDownMinutes int    `json:"channel_down_minutes"`
}

type persistedTelegram struct {
	Enabled            bool   `json:"enabled"`
	BotTokenEnc        string `json:"bot_token_enc,omitempty"`
	ChatID             string `json:"chat_id"`
	APIBaseURL         string `json:"api_base_url"`
	CooldownMinutes    int    `json:"cooldown_minutes"`
	ChannelDownMinutes int    `json:"channel_down_minutes"`
}

// ConfigStore persists dynamic configuration in DATA_DIR/config.json (0600),
// encrypting secrets with an AES-256-GCM key derived from private.pem.
type ConfigStore struct {
	mu       sync.RWMutex
	path     string
	encKey   [32]byte
	data     persistedConfig
	reloadCh chan struct{}
}

// LoadOrInit loads DATA_DIR/config.json or creates it seeded from env vars.
func LoadOrInit(dataDir string, encKey [32]byte, getenv func(string) string) (*ConfigStore, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	path := filepath.Join(dataDir, "config.json")
	cs := &ConfigStore{
		path:     path,
		encKey:   encKey,
		reloadCh: make(chan struct{}, 1),
	}

	if _, err := os.Stat(path); err == nil {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("configstore: read %s: %w", path, err)
		}
		var data persistedConfig
		if err := json.Unmarshal(raw, &data); err != nil {
			return nil, fmt.Errorf("configstore: parse %s: %w", path, err)
		}
		data.IMAP = normalizePersistedIMAP(data.IMAP)
		data.Telegram = normalizePersistedTelegram(data.Telegram)
		cs.data = data
		return cs, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("configstore: stat %s: %w", path, err)
	}

	seed := seedIMAPFromEnv(getenv)
	if seed.Password != "" {
		enc, err := encryptSecret(encKey, seed.Password)
		if err != nil {
			return nil, err
		}
		cs.data.IMAP = toPersistedIMAP(seed, enc)
	} else {
		cs.data.IMAP = toPersistedIMAP(seed, "")
	}
	cs.data.Telegram = normalizePersistedTelegram(persistedTelegram{})
	if err := cs.saveLocked(cs.data); err != nil {
		return nil, err
	}
	return cs, nil
}

// ReloadChan receives a non-blocking signal whenever config.json is updated.
func (s *ConfigStore) ReloadChan() <-chan struct{} {
	return s.reloadCh
}

// GetIMAP returns the full IMAP config including the decrypted password.
func (s *ConfigStore) GetIMAP() (IMAPConfig, error) {
	s.mu.RLock()
	p := s.data.IMAP
	s.mu.RUnlock()

	var password string
	if p.PasswordEnc != "" {
		var err error
		password, err = decryptSecret(s.encKey, p.PasswordEnc)
		if err != nil {
			return IMAPConfig{}, fmt.Errorf("configstore: decrypt IMAP password: %w", err)
		}
	}

	return IMAPConfig{
		Enabled:             p.Enabled,
		Host:                p.Host,
		Port:                p.Port,
		Username:            p.Username,
		Password:            password,
		PollIntervalSeconds: p.PollIntervalSeconds,
		IdleEnabled:         p.IdleEnabled,
		Folders:             append([]string(nil), p.Folders...),
		AllowedSenders:      p.AllowedSenders,
		FetchPlainEmails:    p.FetchPlainEmails,
		PlainFallbackTo:     p.PlainFallbackTo,
		MarkRead:            p.MarkRead,
		PostAction:          p.PostAction,
		ArchiveFolder:       p.ArchiveFolder,
	}, nil
}

// GetIMAPView returns the redacted IMAP configuration safe for API responses.
func (s *ConfigStore) GetIMAPView() IMAPConfigView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.data.IMAP
	return IMAPConfigView{
		Enabled:             p.Enabled,
		Host:                p.Host,
		Port:                p.Port,
		Username:            p.Username,
		HasPassword:         p.PasswordEnc != "",
		PollIntervalSeconds: p.PollIntervalSeconds,
		IdleEnabled:         p.IdleEnabled,
		Folders:             append([]string(nil), p.Folders...),
		AllowedSenders:      p.AllowedSenders,
		FetchPlainEmails:    p.FetchPlainEmails,
		PlainFallbackTo:     p.PlainFallbackTo,
		MarkRead:            p.MarkRead,
		PostAction:          p.PostAction,
		ArchiveFolder:       p.ArchiveFolder,
	}
}

// UpdateIMAP validates, encrypts password (preserving existing when empty),
// atomically persists config.json (0600), and notifies watchers.
func (s *ConfigStore) UpdateIMAP(upd IMAPConfigUpdate) (IMAPConfigView, error) {
	if !isValidPostAction(upd.PostAction) && upd.PostAction != "" {
		return IMAPConfigView{}, fmt.Errorf("configstore: invalid post_action %q", upd.PostAction)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	passEnc := s.data.IMAP.PasswordEnc
	if upd.Password != "" {
		var err error
		passEnc, err = encryptSecret(s.encKey, upd.Password)
		if err != nil {
			return IMAPConfigView{}, err
		}
	}

	next := s.data
	next.IMAP = normalizePersistedIMAP(persistedIMAP{
		Enabled:             upd.Enabled,
		Host:                strings.TrimSpace(upd.Host),
		Port:                upd.Port,
		Username:            strings.TrimSpace(upd.Username),
		PasswordEnc:         passEnc,
		PollIntervalSeconds: upd.PollIntervalSeconds,
		IdleEnabled:         upd.IdleEnabled,
		Folders:             upd.Folders,
		AllowedSenders:      strings.TrimSpace(upd.AllowedSenders),
		FetchPlainEmails:    upd.FetchPlainEmails,
		PlainFallbackTo:     strings.TrimSpace(upd.PlainFallbackTo),
		MarkRead:            upd.MarkRead,
		PostAction:          upd.PostAction,
		ArchiveFolder:       strings.TrimSpace(upd.ArchiveFolder),
	})

	if err := s.saveLocked(next); err != nil {
		return IMAPConfigView{}, err
	}
	s.data = next

	// Non-blocking reload broadcast
	select {
	case s.reloadCh <- struct{}{}:
	default:
	}

	p := s.data.IMAP
	return IMAPConfigView{
		Enabled:             p.Enabled,
		Host:                p.Host,
		Port:                p.Port,
		Username:            p.Username,
		HasPassword:         p.PasswordEnc != "",
		PollIntervalSeconds: p.PollIntervalSeconds,
		IdleEnabled:         p.IdleEnabled,
		Folders:             append([]string(nil), p.Folders...),
		AllowedSenders:      p.AllowedSenders,
		FetchPlainEmails:    p.FetchPlainEmails,
		PlainFallbackTo:     p.PlainFallbackTo,
		MarkRead:            p.MarkRead,
		PostAction:          p.PostAction,
		ArchiveFolder:       p.ArchiveFolder,
	}, nil
}

// GetTelegram returns the full Telegram config including the decrypted bot token.
func (s *ConfigStore) GetTelegram() (TelegramConfig, error) {
	s.mu.RLock()
	p := s.data.Telegram
	s.mu.RUnlock()

	var token string
	if p.BotTokenEnc != "" {
		var err error
		token, err = decryptSecret(s.encKey, p.BotTokenEnc)
		if err != nil {
			return TelegramConfig{}, fmt.Errorf("configstore: decrypt Telegram bot token: %w", err)
		}
	}
	return TelegramConfig{
		Enabled:            p.Enabled,
		BotToken:           token,
		ChatID:             p.ChatID,
		APIBaseURL:         p.APIBaseURL,
		CooldownMinutes:    p.CooldownMinutes,
		ChannelDownMinutes: p.ChannelDownMinutes,
	}, nil
}

// GetTelegramView returns the redacted Telegram config safe for GET API responses.
func (s *ConfigStore) GetTelegramView() TelegramConfigView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.data.Telegram
	return TelegramConfigView{
		Enabled:            p.Enabled,
		HasBotToken:        p.BotTokenEnc != "",
		ChatID:             p.ChatID,
		APIBaseURL:         p.APIBaseURL,
		CooldownMinutes:    p.CooldownMinutes,
		ChannelDownMinutes: p.ChannelDownMinutes,
	}
}

// UpdateTelegram validates, encrypts bot token (preserving existing when empty),
// and atomically persists config.json (0600).
func (s *ConfigStore) UpdateTelegram(upd TelegramConfigUpdate) (TelegramConfigView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tokenEnc := s.data.Telegram.BotTokenEnc
	if upd.BotToken != "" {
		var err error
		tokenEnc, err = encryptSecret(s.encKey, upd.BotToken)
		if err != nil {
			return TelegramConfigView{}, err
		}
	}

	next := s.data
	next.Telegram = normalizePersistedTelegram(persistedTelegram{
		Enabled:            upd.Enabled,
		BotTokenEnc:        tokenEnc,
		ChatID:             strings.TrimSpace(upd.ChatID),
		APIBaseURL:         strings.TrimSpace(upd.APIBaseURL),
		CooldownMinutes:    upd.CooldownMinutes,
		ChannelDownMinutes: upd.ChannelDownMinutes,
	})
	if err := s.saveLocked(next); err != nil {
		return TelegramConfigView{}, err
	}
	s.data = next
	p := s.data.Telegram
	return TelegramConfigView{
		Enabled:            p.Enabled,
		HasBotToken:        p.BotTokenEnc != "",
		ChatID:             p.ChatID,
		APIBaseURL:         p.APIBaseURL,
		CooldownMinutes:    p.CooldownMinutes,
		ChannelDownMinutes: p.ChannelDownMinutes,
	}, nil
}

func normalizePersistedTelegram(p persistedTelegram) persistedTelegram {
	if p.APIBaseURL == "" {
		p.APIBaseURL = "https://api.telegram.org"
	}
	p.APIBaseURL = strings.TrimRight(p.APIBaseURL, "/")
	if p.CooldownMinutes <= 0 {
		p.CooldownMinutes = 30
	}
	if p.ChannelDownMinutes <= 0 {
		p.ChannelDownMinutes = 30
	}
	return p
}

func (s *ConfigStore) saveLocked(data persistedConfig) error {
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("configstore: marshal: %w", err)
	}
	raw = append(raw, '\n')
	if err := fsutil.WriteFileAtomic(s.path, raw, 0o600); err != nil {
		return fmt.Errorf("configstore: persist: %w", err)
	}
	return nil
}

func toPersistedIMAP(c IMAPConfig, passEnc string) persistedIMAP {
	return normalizePersistedIMAP(persistedIMAP{
		Enabled:             c.Enabled,
		Host:                c.Host,
		Port:                c.Port,
		Username:            c.Username,
		PasswordEnc:         passEnc,
		PollIntervalSeconds: c.PollIntervalSeconds,
		IdleEnabled:         c.IdleEnabled,
		Folders:             c.Folders,
		AllowedSenders:      c.AllowedSenders,
		FetchPlainEmails:    c.FetchPlainEmails,
		PlainFallbackTo:     c.PlainFallbackTo,
		MarkRead:            c.MarkRead,
		PostAction:          c.PostAction,
		ArchiveFolder:       c.ArchiveFolder,
	})
}

func normalizePersistedIMAP(p persistedIMAP) persistedIMAP {
	if p.Port <= 0 || p.Port > 65535 {
		p.Port = 993
	}
	if p.PollIntervalSeconds <= 0 {
		p.PollIntervalSeconds = 60
	}
	if len(p.Folders) == 0 {
		p.Folders = []string{"INBOX", "Junk"}
	} else {
		cleaned := make([]string, 0, len(p.Folders))
		for _, f := range p.Folders {
			if t := strings.TrimSpace(f); t != "" {
				cleaned = append(cleaned, t)
			}
		}
		if len(cleaned) == 0 {
			cleaned = []string{"INBOX", "Junk"}
		}
		p.Folders = cleaned
	}
	if !isValidPostAction(p.PostAction) {
		p.PostAction = PostActionDelete
	}
	if p.ArchiveFolder == "" {
		p.ArchiveFolder = "Archive"
	}
	return p
}

func isValidPostAction(a PostAction) bool {
	return a == PostActionKeep || a == PostActionDelete || a == PostActionMove
}

func seedIMAPFromEnv(getenv func(string) string) IMAPConfig {
	parseBool := func(k string, def bool) bool {
		v := strings.TrimSpace(strings.ToLower(getenv(k)))
		if v == "" {
			return def
		}
		return v == "true" || v == "1" || v == "yes"
	}
	parseInt := func(k string, def int) int {
		v := strings.TrimSpace(getenv(k))
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return def
		}
		return n
	}
	folders := []string{"INBOX", "Junk"}
	if raw := strings.TrimSpace(getenv("IMAP_FOLDERS")); raw != "" {
		parts := strings.Split(raw, ",")
		folders = folders[:0]
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				folders = append(folders, t)
			}
		}
	}
	action := PostAction(strings.TrimSpace(strings.ToLower(getenv("IMAP_POST_ACTION"))))
	if !isValidPostAction(action) {
		action = PostActionDelete
	}
	return IMAPConfig{
		Enabled:             parseBool("IMAP_ENABLED", false),
		Host:                strings.TrimSpace(getenv("IMAP_HOST")),
		Port:                parseInt("IMAP_PORT", 993),
		Username:            strings.TrimSpace(getenv("IMAP_USERNAME")),
		Password:            getenv("IMAP_PASSWORD"),
		PollIntervalSeconds: parseInt("IMAP_POLL_INTERVAL_SECONDS", 300),
		IdleEnabled:         parseBool("IMAP_IDLE_ENABLED", false),
		Folders:             folders,
		AllowedSenders:      strings.TrimSpace(getenv("IMAP_ALLOWED_SENDERS")),
		FetchPlainEmails:    parseBool("IMAP_FETCH_PLAIN_EMAILS", false),
		PlainFallbackTo:     strings.TrimSpace(getenv("IMAP_PLAIN_FALLBACK_TO")),
		MarkRead:            parseBool("IMAP_MARK_READ", true),
		PostAction:          action,
		ArchiveFolder:       strings.TrimSpace(getenv("IMAP_ARCHIVE_FOLDER")),
	}
}

func encryptSecret(key [32]byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("configstore: new AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("configstore: new GCM: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("configstore: generate nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptSecret(key [32]byte, encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize+gcm.Overhead() {
		return "", errors.New("encrypted secret too short")
	}
	nonce, ct := raw[:nonceSize], raw[nonceSize:]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}
