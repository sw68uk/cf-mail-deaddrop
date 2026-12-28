package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/authstore"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/configstore"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/store"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/web"
)

type fakeTrigger struct {
	count atomic.Int64
}

func (f *fakeTrigger) TriggerDoorbell() { f.count.Add(1) }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestDoorbellPortIsolationAndValidation(t *testing.T) {
	dir := t.TempDir()
	auth, initCreds, err := authstore.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("authstore: %v", err)
	}
	trig := &fakeTrigger{}
	h := NewDoorbellHandler("/hook/wake", auth, trig)

	// Isolation: non-doorbell routes return 404
	for _, path := range []string{"/", "/api/overview", "/api/config/imap"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s on doorbell port, got %d", path, rec.Code)
		}
	}

	// Wrong method => 405
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/hook/wake", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}

	// Wrong secret => 403
	req := httptest.NewRequest(http.MethodPost, "/hook/wake", nil)
	req.Header.Set("X-Wake-Secret", "wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}

	// Non-empty body => 413 (explicit Content-Length)
	req = httptest.NewRequest(http.MethodPost, "/hook/wake", strings.NewReader("x"))
	req.Header.Set("X-Wake-Secret", initCreds.WakeSecret)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for non-empty body, got %d", rec.Code)
	}

	// Non-empty chunked body (ContentLength == -1) => 413
	req = httptest.NewRequest(http.MethodPost, "/hook/wake", io.NopCloser(strings.NewReader("y")))
	req.ContentLength = -1
	req.Header.Set("X-Wake-Secret", initCreds.WakeSecret)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for chunked non-empty body, got %d", rec.Code)
	}

	// Valid empty POST => 202 and triggers poller
	req = httptest.NewRequest(http.MethodPost, "/hook/wake", nil)
	req.Header.Set("X-Wake-Secret", initCreds.WakeSecret)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted || trig.count.Load() != 1 {
		t.Fatalf("expected 202 and trigger count 1, got %d / %d", rec.Code, trig.count.Load())
	}
}

func TestAdminAPIWakeSecretRotateAndProxySafety(t *testing.T) {
	dir := t.TempDir()
	auth, initCreds, err := authstore.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("authstore: %v", err)
	}
	cs, err := configstore.LoadOrInit(dir, sha256.Sum256([]byte("k")), func(string) string { return "" })
	if err != nil {
		t.Fatalf("configstore: %v", err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer st.Close()

	workerToken := "TOP-SECRET-WORKER-TOKEN-NEVER-LEAK"
	mockHC := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "Bearer "+workerToken {
				t.Errorf("worker proxy missing bearer token")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"counts":{"pending":1,"relayed":2,"failed":0}}`)),
			}, nil
		}),
	}

	doorbell := NewDoorbellHandler("/hook/wake", auth, &fakeTrigger{})
	admin := NewAdminHandler(AdminDeps{
		AuthStore:      auth,
		ConfigStore:    cs,
		StateStore:     st,
		PublicKeyPEM:   "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----",
		WorkerAPIURL:   "https://worker.example.com",
		WorkerAPIToken: workerToken,
		HTTPClient:     mockHC,
		StaticFS:       web.StaticFS,
	})

	// Unauthenticated request => 401
	rec := httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Worker proxy must never leak WORKER_API_TOKEN
	req := httptest.NewRequest(http.MethodGet, "/api/worker/stats", nil)
	req.SetBasicAuth(initCreds.AdminUser, initCreds.AdminPassword)
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), workerToken) {
		t.Fatalf("worker proxy failed or leaked token: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Regenerate X-Wake-Secret: wrong password => 403
	req = httptest.NewRequest(http.MethodPost, "/api/auth/wake-secret/regenerate", strings.NewReader(`{"current_password":"bad"}`))
	req.SetBasicAuth(initCreds.AdminUser, initCreds.AdminPassword)
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad current password, got %d", rec.Code)
	}

	// Regenerate X-Wake-Secret: valid password => 200 + Cache-Control: no-store + immediate rotation
	body, _ := json.Marshal(map[string]string{"current_password": initCreds.AdminPassword})
	req = httptest.NewRequest(http.MethodPost, "/api/auth/wake-secret/regenerate", bytes.NewReader(body))
	req.SetBasicAuth(initCreds.AdminUser, initCreds.AdminPassword)
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("regenerate failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}
	var regenResp struct {
		WakeSecret string `json:"wake_secret"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &regenResp); err != nil || len(regenResp.WakeSecret) != 64 {
		t.Fatalf("unexpected regenerate response: %s", rec.Body.String())
	}

	// Old secret immediately returns 403 on doorbell; new secret returns 202
	dOld := httptest.NewRequest(http.MethodPost, "/hook/wake", nil)
	dOld.Header.Set("X-Wake-Secret", initCreds.WakeSecret)
	dOldRec := httptest.NewRecorder()
	doorbell.ServeHTTP(dOldRec, dOld)
	if dOldRec.Code != http.StatusForbidden {
		t.Fatalf("old wake secret should return 403, got %d", dOldRec.Code)
	}

	dNew := httptest.NewRequest(http.MethodPost, "/hook/wake", nil)
	dNew.Header.Set("X-Wake-Secret", regenResp.WakeSecret)
	dNewRec := httptest.NewRecorder()
	doorbell.ServeHTTP(dNewRec, dNew)
	if dNewRec.Code != http.StatusAccepted {
		t.Fatalf("new wake secret should return 202, got %d", dNewRec.Code)
	}

	// Subsequent GET /api/overview must NOT contain plaintext wake secret
	ovReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	ovReq.SetBasicAuth(initCreds.AdminUser, initCreds.AdminPassword)
	ovRec := httptest.NewRecorder()
	admin.ServeHTTP(ovRec, ovReq)
	if ovRec.Code != http.StatusOK || strings.Contains(ovRec.Body.String(), regenResp.WakeSecret) {
		t.Fatalf("overview leaked wake secret or failed: %d", ovRec.Code)
	}

	// PUT /api/config/imap redacts password in GET response
	putReq := httptest.NewRequest(http.MethodPut, "/api/config/imap", strings.NewReader(`{"enabled":true,"host":"imap.test","port":993,"username":"u","password":"PLAIN-IMAP-PASSWORD","poll_interval_seconds":30,"idle_enabled":true,"folders":["INBOX"],"mark_read":true,"post_action":"keep"}`))
	putReq.SetBasicAuth(initCreds.AdminUser, initCreds.AdminPassword)
	putRec := httptest.NewRecorder()
	admin.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT imap failed: %d %s", putRec.Code, putRec.Body.String())
	}

	getReq := httptest.NewRequest(http.MethodGet, "/api/config/imap", nil)
	getReq.SetBasicAuth(initCreds.AdminUser, initCreds.AdminPassword)
	getRec := httptest.NewRecorder()
	admin.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || strings.Contains(getRec.Body.String(), "PLAIN-IMAP-PASSWORD") || !strings.Contains(getRec.Body.String(), `"has_password":true`) {
		t.Fatalf("GET imap leaked password or missing has_password: %s", getRec.Body.String())
	}

	// Update admin password takes effect immediately
	updBody, _ := json.Marshal(map[string]string{
		"current_password": initCreds.AdminPassword,
		"new_username":     "newadmin",
		"new_password":     "SuperStrongPass#2026",
	})
	updReq := httptest.NewRequest(http.MethodPost, "/api/auth/admin", bytes.NewReader(updBody))
	updReq.SetBasicAuth(initCreds.AdminUser, initCreds.AdminPassword)
	updRec := httptest.NewRecorder()
	admin.ServeHTTP(updRec, updReq)
	if updRec.Code != http.StatusOK {
		t.Fatalf("update admin failed: %d %s", updRec.Code, updRec.Body.String())
	}

	oldAuthReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	oldAuthReq.SetBasicAuth(initCreds.AdminUser, initCreds.AdminPassword)
	oldAuthRec := httptest.NewRecorder()
	admin.ServeHTTP(oldAuthRec, oldAuthReq)
	if oldAuthRec.Code != http.StatusUnauthorized {
		t.Fatalf("old admin password should return 401, got %d", oldAuthRec.Code)
	}

	newAuthReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	newAuthReq.SetBasicAuth("newadmin", "SuperStrongPass#2026")
	newAuthRec := httptest.NewRecorder()
	admin.ServeHTTP(newAuthRec, newAuthReq)
	if newAuthRec.Code != http.StatusOK {
		t.Fatalf("new admin password should return 200, got %d", newAuthRec.Code)
	}
}
