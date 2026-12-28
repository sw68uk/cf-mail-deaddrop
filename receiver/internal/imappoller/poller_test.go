package imappoller

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/configstore"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/pipeline"
)

type fakeIMAPClient struct {
	mu           sync.Mutex
	supportsIDLE bool
	folders      map[string][]MailboxMessage
	current      string
	markedRead   []uint32
	deleted      []uint32
	moved        map[uint32]string
	idleStarted  atomic.Int64
	idleStopped  atomic.Int64
	triggerCh    chan struct{}
	idleErr      error
}

func newFakeIMAPClient(supportsIDLE bool) *fakeIMAPClient {
	return &fakeIMAPClient{
		supportsIDLE: supportsIDLE,
		folders:      make(map[string][]MailboxMessage),
		moved:        make(map[uint32]string),
		triggerCh:    make(chan struct{}, 1),
	}
}

func (f *fakeIMAPClient) SupportsIDLE() bool { return f.supportsIDLE }

func (f *fakeIMAPClient) SelectFolder(_ context.Context, folder string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.current = folder
	return nil
}

func (f *fakeIMAPClient) FetchAllPEEK(_ context.Context) ([]MailboxMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]MailboxMessage(nil), f.folders[f.current]...), nil
}

func (f *fakeIMAPClient) MarkRead(_ context.Context, uid uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.markedRead = append(f.markedRead, uid)
	return nil
}

func (f *fakeIMAPClient) DeleteAndExpunge(_ context.Context, uid uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, uid)
	return nil
}

func (f *fakeIMAPClient) Move(_ context.Context, uid uint32, archiveFolder string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.moved[uid] = archiveFolder
	return nil
}

func (f *fakeIMAPClient) Idle(ctx context.Context, _ time.Duration, onExists func()) error {
	f.idleStarted.Add(1)
	defer f.idleStopped.Add(1)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-f.triggerCh:
			if onExists != nil {
				onExists()
			}
		}
	}
}

func (f *fakeIMAPClient) Close() error { return nil }

type mockIMAPProcessor struct {
	mu       sync.Mutex
	encCalls [][]byte
	plainCnt int
	tempErr  bool
}

func (m *mockIMAPProcessor) ProcessEncrypted(_ context.Context, _ string, rawEnc []byte) pipeline.Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.encCalls = append(m.encCalls, rawEnc)
	if m.tempErr {
		return pipeline.Result{TempErr: true, Err: errors.New("451")}
	}
	return pipeline.Result{ID: "enc-1", Channel: "imap"}
}

func (m *mockIMAPProcessor) ProcessPlain(_ context.Context, _ []byte, _ string) pipeline.Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.plainCnt++
	return pipeline.Result{ID: "plain-1", Channel: "imap-plain"}
}

func buildTestEncEmail(from string, payload []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(payload)
	return []byte(
		"From: " + from + "\r\n" +
			"To: fallback@example.com\r\n" +
			"Subject: Relay [test]\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: multipart/mixed; boundary=\"BND\"\r\n\r\n" +
			"--BND\r\nContent-Type: text/plain\r\n\r\nhi\r\n" +
			"--BND\r\nContent-Type: application/octet-stream; name=\"m.enc\"\r\n" +
			"Content-Transfer-Encoding: base64\r\n" +
			"Content-Disposition: attachment; filename=\"m.enc\"\r\n\r\n" +
			b64 + "\r\n--BND--\r\n",
	)
}

func TestMatchesSender(t *testing.T) {
	if !MatchesSender("Anyone <x@y.com>", "") {
		t.Fatal("empty allowed_senders should match all")
	}
	if !MatchesSender("Anyone <x@y.com>", "*") {
		t.Fatal("* should match all")
	}
	if !MatchesSender("Relay <RELAY@Domain.COM>", "a@b.com, relay@domain.com") {
		t.Fatal("expected case-insensitive match")
	}
	if MatchesSender("evil@attacker.com", "relay@domain.com") {
		t.Fatal("unexpected match for disallowed sender")
	}
	if MatchesSender("relay@domain.com <evil@attacker.com>", "relay@domain.com") {
		t.Fatal("display name spoofing must NOT match")
	}
}

func TestIMAPPoliciesAndPostActions(t *testing.T) {
	key := sha256.Sum256([]byte("test-key"))
	cs, err := configstore.LoadOrInit(t.TempDir(), key, func(string) string { return "" })
	if err != nil {
		t.Fatalf("configstore: %v", err)
	}

	encPayload := []byte("MRL1-FAKE-BYTES")
	client := newFakeIMAPClient(false)
	client.folders["INBOX"] = []MailboxMessage{
		{UID: 1, Raw: buildTestEncEmail("Relay <relay@example.com>", encPayload)},
		{UID: 2, Raw: []byte("From: relay@example.com\r\nSubject: Plain\r\n\r\nplain body\r\n")},
		{UID: 3, Raw: buildTestEncEmail("spammer@evil.com", encPayload)},
	}

	proc := &mockIMAPProcessor{}
	poller := New(cs, proc, func(context.Context, configstore.IMAPConfig) (Client, error) { return client, nil })

	// 1. fetch_plain_emails=false, allowed_senders=relay@example.com, mark_read=true, post_action=move
	_, err = cs.UpdateIMAP(configstore.IMAPConfigUpdate{
		Enabled:             true,
		Host:                "imap.example.com",
		Port:                993,
		Username:            "u",
		Password:            "p",
		PollIntervalSeconds: 60,
		Folders:             []string{"INBOX"},
		AllowedSenders:      "relay@example.com",
		FetchPlainEmails:    false,
		MarkRead:            true,
		PostAction:          configstore.PostActionMove,
		ArchiveFolder:       "Done",
	})
	if err != nil {
		t.Fatalf("UpdateIMAP: %v", err)
	}

	if _, err := poller.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if len(proc.encCalls) != 1 || string(proc.encCalls[0]) != string(encPayload) {
		t.Fatalf("unexpected encCalls: %+v", proc.encCalls)
	}
	if proc.plainCnt != 0 {
		t.Fatalf("plain email should be skipped when fetch_plain_emails=false")
	}
	if len(client.markedRead) != 1 || client.markedRead[0] != 1 {
		t.Fatalf("expected only UID 1 marked read, got %v", client.markedRead)
	}
	if client.moved[1] != "Done" || len(client.moved) != 1 {
		t.Fatalf("expected UID 1 moved to Done, got %v", client.moved)
	}

	// 2. Enable fetch_plain_emails=true, post_action=delete, mark_read=false
	_, _ = cs.UpdateIMAP(configstore.IMAPConfigUpdate{
		Enabled:             true,
		Host:                "imap.example.com",
		Port:                993,
		Username:            "u",
		Password:            "",
		PollIntervalSeconds: 60,
		Folders:             []string{"INBOX"},
		AllowedSenders:      "relay@example.com",
		FetchPlainEmails:    true,
		MarkRead:            false,
		PostAction:          configstore.PostActionDelete,
	})
	client.markedRead = nil
	client.deleted = nil
	if _, err := poller.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce 2: %v", err)
	}
	if proc.plainCnt != 1 {
		t.Fatalf("expected 1 plain email processed, got %d", proc.plainCnt)
	}
	if len(client.markedRead) != 0 {
		t.Fatalf("expected no mark_read when MarkRead=false, got %v", client.markedRead)
	}
	if len(client.deleted) != 2 {
		t.Fatalf("expected UID 1 & 2 deleted, got %v", client.deleted)
	}
}

func TestIMAPIDLEHotReloadAndUnsupportedFallback(t *testing.T) {
	key := sha256.Sum256([]byte("test-key"))
	cs, err := configstore.LoadOrInit(t.TempDir(), key, func(string) string { return "" })
	if err != nil {
		t.Fatalf("configstore: %v", err)
	}

	client := newFakeIMAPClient(true)
	client.folders["INBOX"] = []MailboxMessage{}
	proc := &mockIMAPProcessor{}
	poller := New(cs, proc, func(context.Context, configstore.IMAPConfig) (Client, error) { return client, nil })
	poller.backoffBase = 10 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go poller.Run(ctx)

	// Enable with IDLE=true
	_, _ = cs.UpdateIMAP(configstore.IMAPConfigUpdate{
		Enabled:             true,
		Host:                "imap.example.com",
		Port:                993,
		Username:            "u",
		Password:            "p",
		PollIntervalSeconds: 60,
		IdleEnabled:         true,
		Folders:             []string{"INBOX"},
		PostAction:          configstore.PostActionKeep,
	})

	deadline := time.Now().Add(time.Second)
	for poller.IdleState() != IdleStateConnected && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if poller.IdleState() != IdleStateConnected {
		t.Fatalf("expected idleState=connected, got %s", poller.IdleState())
	}

	// Simulate EXISTS event -> triggers sync immediately
	client.mu.Lock()
	client.folders["INBOX"] = []MailboxMessage{{UID: 1, Raw: buildTestEncEmail("a@b.com", []byte("enc"))}}
	client.mu.Unlock()
	client.triggerCh <- struct{}{}

	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		proc.mu.Lock()
		n := len(proc.encCalls)
		proc.mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	proc.mu.Lock()
	gotEnc := len(proc.encCalls)
	proc.mu.Unlock()
	if gotEnc < 1 {
		t.Fatal("expected IDLE EXISTS event to trigger immediate fetch")
	}

	// Hot-reload disabling IDLE must cancel the active IDLE session immediately
	_, _ = cs.UpdateIMAP(configstore.IMAPConfigUpdate{
		Enabled:             true,
		Host:                "imap.example.com",
		Port:                993,
		Username:            "u",
		Password:            "",
		PollIntervalSeconds: 60,
		IdleEnabled:         false,
		Folders:             []string{"INBOX"},
		PostAction:          configstore.PostActionKeep,
	})
	deadline = time.Now().Add(time.Second)
	for poller.IdleState() != IdleStateDisabled && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if poller.IdleState() != IdleStateDisabled || client.idleStopped.Load() < 1 {
		t.Fatalf("expected IDLE stopped on hot reload: state=%s stopped=%d", poller.IdleState(), client.idleStopped.Load())
	}

	// Server without IDLE capability degrades gracefully to "unsupported"
	noIdleClient := newFakeIMAPClient(false)
	poller2 := New(cs, proc, func(context.Context, configstore.IMAPConfig) (Client, error) { return noIdleClient, nil })
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go poller2.Run(ctx2)
	_, _ = cs.UpdateIMAP(configstore.IMAPConfigUpdate{
		Enabled:             true,
		Host:                "imap.example.com",
		Port:                993,
		Username:            "u",
		Password:            "",
		PollIntervalSeconds: 60,
		IdleEnabled:         true,
		Folders:             []string{"INBOX"},
		PostAction:          configstore.PostActionKeep,
	})
	deadline = time.Now().Add(time.Second)
	for poller2.IdleState() != IdleStateUnsupported && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if poller2.IdleState() != IdleStateUnsupported {
		t.Fatalf("expected idleState=unsupported when server lacks IDLE, got %s", poller2.IdleState())
	}
}
