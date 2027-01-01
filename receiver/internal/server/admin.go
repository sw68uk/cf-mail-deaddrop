package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/authstore"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/configstore"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/store"
)

const sessionCookieName = "mrl_admin_session"

// ProbeResult represents a single connectivity diagnostic outcome.
type ProbeResult struct {
	OK        bool   `json:"ok"`
	Enabled   bool   `json:"enabled"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// AdminDeps holds all dependencies wired into the private Admin HTTP server.
type AdminDeps struct {
	AuthStore      *authstore.AuthStore
	ConfigStore    *configstore.ConfigStore
	StateStore     *store.Store
	PublicKeyPEM   string
	WorkerAPIURL   string
	WorkerAPIToken string
	HTTPClient     *http.Client
	StaticFS       fs.FS

	LastDoorbellAt  func() time.Time
	TriggerR2Sync   func()
	ReplayR2Failed  func(r *http.Request) (int, error)
	TriggerIMAPSync func()
	IMAPIdleState  func() string
	ProbeR2        func(r *http.Request) (time.Duration, error)
	ProbeLMTP      func(r *http.Request) (time.Duration, error)
	ProbeIMAP      func(r *http.Request) (time.Duration, bool, error)
	TestIMAP       func(r *http.Request, cfg configstore.IMAPConfig) (time.Duration, error)
	TestTelegram   func(r *http.Request, cfg configstore.TelegramConfig) error
	GetCFQuota     func(r *http.Request) any
}

type sessionEntry struct {
	expiresAt time.Time
}

type AdminServer struct {
	deps       AdminDeps
	httpClient *http.Client
	mux        *http.ServeMux

	sessMu   sync.RWMutex
	sessions map[string]sessionEntry
}

// NewAdminHandler builds the strictly authenticated private Admin API + embedded Web UI handler.
func NewAdminHandler(deps AdminDeps) http.Handler {
	hc := deps.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 8 * time.Second}
	}
	s := &AdminServer{
		deps:       deps,
		httpClient: hc,
		mux:        http.NewServeMux(),
		sessions:   make(map[string]sessionEntry),
	}
	s.routes()
	return s.mux
}

func (s *AdminServer) routes() {
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/logout", s.requireAuth(s.handleLogout))
	s.mux.HandleFunc("GET /api/overview", s.requireAuth(s.handleOverview))
	s.mux.HandleFunc("GET /api/diagnostics", s.requireAuth(s.handleDiagnostics))
	s.mux.HandleFunc("GET /api/worker/stats", s.requireAuth(s.handleWorkerStats))
	s.mux.HandleFunc("POST /api/worker/probe-doorbell", s.requireAuth(s.handleWorkerProbe))
	s.mux.HandleFunc("POST /api/worker/send-test-email", s.requireAuth(s.handleWorkerSendTestEmail))
	s.mux.HandleFunc("GET /api/cf/quota", s.requireAuth(s.handleCFQuota))
	s.mux.HandleFunc("GET /api/config/imap", s.requireAuth(s.handleGetIMAPConfig))
	s.mux.HandleFunc("PUT /api/config/imap", s.requireAuth(s.handlePutIMAPConfig))
	s.mux.HandleFunc("POST /api/config/imap/test", s.requireAuth(s.handleTestIMAPConfig))
	s.mux.HandleFunc("GET /api/config/telegram", s.requireAuth(s.handleGetTelegramConfig))
	s.mux.HandleFunc("PUT /api/config/telegram", s.requireAuth(s.handlePutTelegramConfig))
	s.mux.HandleFunc("POST /api/config/telegram/test", s.requireAuth(s.handleTestTelegramConfig))
	s.mux.HandleFunc("POST /api/auth/admin", s.requireAuth(s.handleUpdateAdmin))
	s.mux.HandleFunc("POST /api/auth/wake-secret/regenerate", s.requireAuth(s.handleRegenerateWakeSecret))
	s.mux.HandleFunc("POST /api/sync/r2", s.requireAuth(s.handleSyncR2))
	s.mux.HandleFunc("POST /api/r2/replay-failed", s.requireAuth(s.handleReplayR2Failed))
	s.mux.HandleFunc("POST /api/sync/imap", s.requireAuth(s.handleSyncIMAP))

	if s.deps.StaticFS != nil {
		fileServer := http.FileServer(http.FS(s.deps.StaticFS))
		// /decrypt/ is a purely static, zero-backend offline PWA with no secrets
		// or API access; serve it without auth so PWA installation and Service
		// Worker caching work cleanly without credential prompts.
		if decryptSub, err := fs.Sub(s.deps.StaticFS, "decrypt"); err == nil {
			decryptHandler := http.StripPrefix("/decrypt/", http.FileServer(http.FS(decryptSub)))
			s.mux.Handle("GET /decrypt/", decryptHandler)
		}
		s.mux.HandleFunc("/", s.requireAuthPage(fileServer))
	}
}

func (s *AdminServer) isAuthenticated(r *http.Request) bool {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		s.sessMu.RLock()
		ent, ok := s.sessions[c.Value]
		s.sessMu.RUnlock()
		if ok && time.Now().Before(ent.expiresAt) {
			return true
		}
	}
	if user, pass, ok := r.BasicAuth(); ok {
		return s.deps.AuthStore.VerifyAdmin(user, pass)
	}
	return false
}

func (s *AdminServer) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !s.isAuthenticated(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="cf-mail-deaddrop-admin"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (s *AdminServer) requireAuthPage(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="cf-mail-deaddrop-admin"`)
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	}
}

func (s *AdminServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if !s.deps.AuthStore.VerifyAdmin(req.Username, req.Password) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}

	tokBytes := make([]byte, 24)
	_, _ = rand.Read(tokBytes)
	tok := hex.EncodeToString(tokBytes)
	s.sessMu.Lock()
	s.sessions[tok] = sessionEntry{expiresAt: time.Now().Add(24 * time.Hour)}
	s.sessMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecureRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   86400,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *AdminServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecureRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func isSecureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *AdminServer) handleOverview(w http.ResponseWriter, _ *http.Request) {
	stats, _ := s.deps.StateStore.StatsByChannel()
	recent, _ := s.deps.StateStore.Recent(50)
	if recent == nil {
		recent = []store.Entry{}
	}

	var lastDoorbell *string
	if s.deps.LastDoorbellAt != nil {
		if t := s.deps.LastDoorbellAt(); !t.IsZero() {
			formatted := t.UTC().Format(time.RFC3339)
			lastDoorbell = &formatted
		}
	}
	idleState := "disabled"
	if s.deps.IMAPIdleState != nil {
		idleState = s.deps.IMAPIdleState()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"stats":             stats,
		"recent":            recent,
		"last_doorbell_at":  lastDoorbell,
		"public_key_pem":    s.deps.PublicKeyPEM,
		"auth":              s.deps.AuthStore.Status(),
		"imap_idle_state":   idleState,
		"worker_configured": s.workerConfigured(),
	})
}

func (s *AdminServer) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	var (
		r2      = ProbeResult{Enabled: true}
		lmtpRes = ProbeResult{Enabled: true}
		imapRes = ProbeResult{Enabled: false}
		wg      sync.WaitGroup
	)

	const probeTimeout = 10 * time.Second

	if s.deps.ProbeR2 != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
			defer cancel()
			lat, err := s.deps.ProbeR2(r.Clone(ctx))
			r2.LatencyMS = lat.Milliseconds()
			r2.OK = err == nil
			if err != nil {
				r2.Error = err.Error()
			}
		}()
	}

	if s.deps.ProbeLMTP != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
			defer cancel()
			lat, err := s.deps.ProbeLMTP(r.Clone(ctx))
			lmtpRes.LatencyMS = lat.Milliseconds()
			lmtpRes.OK = err == nil
			if err != nil {
				lmtpRes.Error = err.Error()
			}
		}()
	}

	if s.deps.ProbeIMAP != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
			defer cancel()
			lat, enabled, err := s.deps.ProbeIMAP(r.Clone(ctx))
			imapRes.Enabled = enabled
			imapRes.LatencyMS = lat.Milliseconds()
			imapRes.OK = enabled && err == nil
			if err != nil {
				imapRes.Error = err.Error()
			}
		}()
	}

	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{
		"r2":   r2,
		"lmtp": lmtpRes,
		"imap": imapRes,
	})
}

func (s *AdminServer) workerConfigured() bool {
	return strings.TrimSpace(s.deps.WorkerAPIURL) != "" && strings.TrimSpace(s.deps.WorkerAPIToken) != ""
}

func (s *AdminServer) proxyWorker(r *http.Request, method, path string) (int, []byte, error) {
	base := strings.TrimRight(strings.TrimSpace(s.deps.WorkerAPIURL), "/")
	req, err := http.NewRequestWithContext(r.Context(), method, base+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(s.deps.WorkerAPIToken))
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, body, err
}

func (s *AdminServer) handleWorkerStats(w http.ResponseWriter, r *http.Request) {
	if !s.workerConfigured() {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false})
		return
	}
	status, body, err := s.proxyWorker(r, http.MethodGet, "/api/stats")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"configured": true, "error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *AdminServer) handleWorkerProbe(w http.ResponseWriter, r *http.Request) {
	if !s.workerConfigured() {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false})
		return
	}
	status, body, err := s.proxyWorker(r, http.MethodPost, "/api/probe-doorbell")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"configured": true, "error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *AdminServer) handleWorkerSendTestEmail(w http.ResponseWriter, r *http.Request) {
	if !s.workerConfigured() {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false})
		return
	}
	status, body, err := s.proxyWorker(r, http.MethodPost, "/api/send-test-email")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"configured": true, "error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *AdminServer) handleCFQuota(w http.ResponseWriter, r *http.Request) {
	if s.deps.GetCFQuota == nil {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.GetCFQuota(r))
}

func (s *AdminServer) handleGetIMAPConfig(w http.ResponseWriter, _ *http.Request) {
	view := s.deps.ConfigStore.GetIMAPView()
	idleState := "disabled"
	if s.deps.IMAPIdleState != nil {
		idleState = s.deps.IMAPIdleState()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":     view,
		"idle_state": idleState,
	})
}

func (s *AdminServer) handlePutIMAPConfig(w http.ResponseWriter, r *http.Request) {
	var upd configstore.IMAPConfigUpdate
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&upd); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	view, err := s.deps.ConfigStore.UpdateIMAP(upd)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": view, "ok": true})
}

func (s *AdminServer) handleTestIMAPConfig(w http.ResponseWriter, r *http.Request) {
	if s.deps.TestIMAP == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "IMAP test not available"})
		return
	}
	var upd configstore.IMAPConfigUpdate
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&upd)
	}

	saved, err := s.deps.ConfigStore.GetIMAP()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	cfg := saved
	if strings.TrimSpace(upd.Host) != "" {
		cfg.Host = strings.TrimSpace(upd.Host)
	}
	if upd.Port > 0 {
		cfg.Port = upd.Port
	}
	if strings.TrimSpace(upd.Username) != "" {
		cfg.Username = strings.TrimSpace(upd.Username)
	}
	if upd.Password != "" {
		cfg.Password = upd.Password
	}
	if len(upd.Folders) > 0 {
		cfg.Folders = upd.Folders
	}

	lat, err := s.deps.TestIMAP(r, cfg)
	if err != nil {
		writeJSON(w, http.StatusOK, ProbeResult{OK: false, Enabled: true, LatencyMS: lat.Milliseconds(), Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, ProbeResult{OK: true, Enabled: true, LatencyMS: lat.Milliseconds()})
}

func (s *AdminServer) handleUpdateAdmin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	err := s.deps.AuthStore.UpdateAdmin(req.CurrentPassword, req.NewUsername, req.NewPassword)
	if err != nil {
		if errors.Is(err, authstore.ErrInvalidCurrentPassword) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid current password"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auth": s.deps.AuthStore.Status()})
}

func (s *AdminServer) handleRegenerateWakeSecret(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		CurrentPassword string `json:"current_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	plaintext, updatedAt, err := s.deps.AuthStore.RegenerateWakeSecret(req.CurrentPassword)
	if err != nil {
		if errors.Is(err, authstore.ErrInvalidCurrentPassword) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid current password"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"wake_secret":            plaintext,
		"wake_secret_updated_at": updatedAt.UTC().Format(time.RFC3339),
	})
}

func (s *AdminServer) handleSyncR2(w http.ResponseWriter, _ *http.Request) {
	if s.deps.TriggerR2Sync != nil {
		s.deps.TriggerR2Sync()
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

func (s *AdminServer) handleReplayR2Failed(w http.ResponseWriter, r *http.Request) {
	if s.deps.ReplayR2Failed == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "R2 replay not available"})
		return
	}
	count, err := s.deps.ReplayR2Failed(r)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "replayed": count, "error": err.Error()})
		return
	}
	if count > 0 && s.deps.TriggerR2Sync != nil {
		s.deps.TriggerR2Sync()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "replayed": count})
}

func (s *AdminServer) handleSyncIMAP(w http.ResponseWriter, _ *http.Request) {
	if s.deps.TriggerIMAPSync != nil {
		s.deps.TriggerIMAPSync()
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

func (s *AdminServer) handleGetTelegramConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"config": s.deps.ConfigStore.GetTelegramView()})
}

func (s *AdminServer) handlePutTelegramConfig(w http.ResponseWriter, r *http.Request) {
	var upd configstore.TelegramConfigUpdate
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&upd); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	view, err := s.deps.ConfigStore.UpdateTelegram(upd)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": view, "ok": true})
}

func (s *AdminServer) handleTestTelegramConfig(w http.ResponseWriter, r *http.Request) {
	if s.deps.TestTelegram == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "Telegram test not available"})
		return
	}
	var upd configstore.TelegramConfigUpdate
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&upd)
	}
	saved, err := s.deps.ConfigStore.GetTelegram()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	cfg := saved
	if upd.BotToken != "" {
		cfg.BotToken = upd.BotToken
	}
	if strings.TrimSpace(upd.ChatID) != "" {
		cfg.ChatID = strings.TrimSpace(upd.ChatID)
	}
	if strings.TrimSpace(upd.APIBaseURL) != "" {
		cfg.APIBaseURL = strings.TrimSpace(upd.APIBaseURL)
	}
	if err := s.deps.TestTelegram(r, cfg); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
