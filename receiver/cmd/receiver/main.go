package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/authstore"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/cfquota"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/configstore"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/imappoller"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/keystore"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/lmtp"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/notify"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/pipeline"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/r2poller"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/server"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/store"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/web"
)

func getenvDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func getenvInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func getenvNonNegInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return def
	}
	return n
}

func getenvDuration(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

func main() {
	dataDir := getenvDefault("DATA_DIR", "/data")
	doorbellAddr := getenvDefault("DOORBELL_ADDR", ":8787")
	doorbellPath := getenvDefault("DOORBELL_PATH", "/hook/wake")
	adminAddr := getenvDefault("ADMIN_ADDR", ":8080")
	lmtpHost := getenvDefault("LMTP_HOST", "127.0.0.1")
	lmtpPort := getenvInt("LMTP_PORT", 24)
	lmtpLHLO := getenvDefault("LMTP_LHLO_HOST", "cf-mail-deaddrop.local")
	lmtpMinIntervalMS := getenvNonNegInt("LMTP_MIN_INTERVAL_MS", 100)
	lmtpDataTimeout := getenvDuration("LMTP_DATA_TIMEOUT", 120*time.Second)
	r2PollInterval := getenvDuration("R2_POLL_INTERVAL", 15*time.Minute)
	retentionDays := getenvInt("RETENTION_DAYS", 14)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 1. RSA-4096 keypair (auto-generated on first run; private key never logged)
	ks, keysCreated, err := keystore.LoadOrInit(dataDir)
	if err != nil {
		log.Fatalf("init keystore: %v", err)
	}
	if keysCreated {
		log.Printf("keystore: generated new RSA-4096 key pair at %s and %s", ks.PrivatePath(), ks.PublicPath())
	} else {
		log.Printf("keystore: loaded existing RSA key pair from %s", ks.PublicPath())
	}

	// 2. Hash-only auth.json (auto-generated & printed ONCE on first run)
	authStore, initCreds, err := authstore.LoadOrInit(dataDir)
	if err != nil {
		log.Fatalf("init authstore: %v", err)
	}
	if initCreds != nil {
		fmt.Println("==========================================================================")
		fmt.Println("  FIRST-RUN INITIAL CREDENTIALS (SHOWN ONCE - SAVE THEM SECURELY NOW!)")
		fmt.Println("  Only strong hashes are persisted in auth.json (mode 0600).")
		fmt.Println("--------------------------------------------------------------------------")
		fmt.Printf("  ADMIN_USER:    %s\n", initCreds.AdminUser)
		fmt.Printf("  ADMIN_PASSWORD:%s\n", " "+initCreds.AdminPassword)
		fmt.Printf("  X-Wake-Secret: %s\n", initCreds.WakeSecret)
		fmt.Println("==========================================================================")
	}

	// 3. Dynamic config.json (encrypted IMAP password, hot-reloadable)
	cfgStore, err := configstore.LoadOrInit(dataDir, ks.DeriveConfigKey(), os.Getenv)
	if err != nil {
		log.Fatalf("init configstore: %v", err)
	}

	// 4. SQLite dedup & audit store
	stateStore, err := store.Open(dataDir)
	if err != nil {
		log.Fatalf("open sqlite store: %v", err)
	}
	defer stateStore.Close()

	// Periodic retention cleanup
	go func() {
		_, _ = stateStore.CleanupOlderThan(retentionDays, time.Now())
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				_, _ = stateStore.CleanupOlderThan(retentionDays, now)
			}
		}
	}()

	// 5. Core LMTP client, notifier, channel monitor, quota monitor & unified pipeline
	tgNotifier := notify.NewTelegramNotifier(cfgStore, nil)
	chanMonitor := notify.NewChannelMonitor(cfgStore, tgNotifier)
	quotaClient := cfquota.NewClient(os.Getenv("CF_ACCOUNT_ID"), os.Getenv("CF_ANALYTICS_TOKEN"))
	quotaMonitor := cfquota.NewMonitor(
		quotaClient,
		tgNotifier,
		getenvDuration("CF_QUOTA_INTERVAL", time.Hour),
		float64(getenvInt("CF_QUOTA_WARN_PERCENT", 80)),
	)
	go quotaMonitor.Run(ctx)

	lmtpClient := lmtp.NewClient(lmtpHost, lmtpPort)
	lmtpClient.Hostname = strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(lmtpLHLO)
	lmtpClient.DataTimeout = lmtpDataTimeout
	pipe := pipeline.New(ks.PrivateKey(), stateStore, lmtpClient)
	pipe.SetMinInterval(time.Duration(lmtpMinIntervalMS) * time.Millisecond)
	pipe.SetAlertReporter(chanMonitor)

	// 6. R2 primary poller (S3-compatible API)
	s3Adapter, err := r2poller.NewS3Adapter(ctx, r2poller.S3Config{
		Endpoint:        strings.TrimSpace(os.Getenv("R2_ENDPOINT")),
		Region:          getenvDefault("R2_REGION", "auto"),
		Bucket:          strings.TrimSpace(os.Getenv("R2_BUCKET")),
		AccessKeyID:     strings.TrimSpace(os.Getenv("R2_ACCESS_KEY_ID")),
		SecretAccessKey: strings.TrimSpace(os.Getenv("R2_SECRET_ACCESS_KEY")),
	})
	if err != nil {
		log.Fatalf("init R2 S3 adapter: %v", err)
	}
	r2Poller := r2poller.New(s3Adapter, pipe, r2PollInterval)
	r2Poller.SetAlertReporter(chanMonitor)
	go r2Poller.Run(ctx)

	// 7. Fallback IMAP poller (supports live hot-reload & optional RFC 2177 IDLE)
	imapPoller := imappoller.New(cfgStore, pipe, imappoller.DefaultDialer)
	imapPoller.SetAlertReporter(chanMonitor)
	go imapPoller.Run(ctx)

	// 8. Dual-port isolated HTTP servers
	doorbellSrv := &http.Server{
		Addr:              doorbellAddr,
		Handler:           server.NewDoorbellHandler(doorbellPath, authStore, r2Poller),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
	}

	adminSrv := &http.Server{
		Addr: adminAddr,
		Handler: server.NewAdminHandler(server.AdminDeps{
			AuthStore:       authStore,
			ConfigStore:     cfgStore,
			StateStore:      stateStore,
			PublicKeyPEM:    ks.PublicKeyPEM(),
			WorkerAPIURL:    strings.TrimSpace(os.Getenv("WORKER_API_URL")),
			WorkerAPIToken:  strings.TrimSpace(os.Getenv("WORKER_API_TOKEN")),
			StaticFS:        web.StaticFS,
			LastDoorbellAt:  r2Poller.LastDoorbellAt,
			TriggerR2Sync:   r2Poller.TriggerManual,
			ReplayR2Failed: func(r *http.Request) (int, error) {
				return r2Poller.ReplayFailed(r.Context())
			},
			TriggerIMAPSync: imapPoller.TriggerManual,
			IMAPIdleState:   imapPoller.IdleState,
			ProbeR2: func(r *http.Request) (time.Duration, error) {
				return r2Poller.Probe(r.Context())
			},
			ProbeLMTP: func(r *http.Request) (time.Duration, error) {
				return lmtpClient.Probe(r.Context())
			},
			ProbeIMAP: func(r *http.Request) (time.Duration, bool, error) {
				return imapPoller.Probe(r.Context())
			},
			TestIMAP: func(r *http.Request, cfg configstore.IMAPConfig) (time.Duration, error) {
				return imapPoller.TestConnection(r.Context(), cfg)
			},
			TestTelegram: func(r *http.Request, cfg configstore.TelegramConfig) error {
				return tgNotifier.SendTest(r.Context(), cfg)
			},
			GetCFQuota: func(_ *http.Request) any {
				return quotaMonitor.Latest()
			},
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}

	go func() {
		log.Printf("doorbell server listening on %s%s", doorbellAddr, doorbellPath)
		if err := doorbellSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("doorbell server failed: %v", err)
		}
	}()

	go func() {
		log.Printf("admin server listening on %s (keep private/LAN-only)", adminAddr)
		if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("admin server failed: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = doorbellSrv.Shutdown(shutdownCtx)
	_ = adminSrv.Shutdown(shutdownCtx)
}
