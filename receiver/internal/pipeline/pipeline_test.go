package pipeline

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/crypto"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/lmtp"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/store"
)

type fakeDeliverer struct {
	calls    int
	lastFrom string
	lastTo   string
	lastMsg  []byte
	err      error
}

func (f *fakeDeliverer) Deliver(_ context.Context, from, to string, raw []byte) error {
	f.calls++
	f.lastFrom = from
	f.lastTo = to
	f.lastMsg = bytes.Clone(raw)
	return f.err
}

func TestPrependRelayHeadersPreservesDKIMBytes(t *testing.T) {
	orig := []byte(
		"DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s1; b=abc==\r\n" +
			"From: sender@example.com\r\n" +
			"To: recv@example.com\r\n" +
			"Subject: 中文 DKIM 保持测试\r\n" +
			"\r\n" +
			"body line 1\nmixed-lf\r\nbody line 2\r\n",
	)
	out := PrependRelayHeaders(orig, ChannelR2, "uuid-123")
	expectedPrefix := "X-Relay-Channel: r2\r\nX-Relay-ID: uuid-123\r\n"
	if !strings.HasPrefix(string(out), expectedPrefix) {
		t.Fatalf("missing expected prefix: got %q", string(out[:len(expectedPrefix)]))
	}
	if !bytes.Equal(out[len(expectedPrefix):], orig) {
		t.Fatal("original email bytes were altered after prepending relay headers")
	}

	// Header injection via crafted CRLF in uniqueID must be neutralized
	injected := PrependRelayHeaders(orig, "r2\r\nX-Evil: 1", "id\r\nBcc: evil@x")
	if !strings.HasPrefix(string(injected), "X-Relay-Channel: r2X-Evil: 1\r\nX-Relay-ID: idBcc: evil@x\r\n") {
		t.Fatalf("CRLF injection was not stripped: %q", string(injected[:80]))
	}
}

func TestPipelineEncryptedDedupAndErrors(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	rawEmail := []byte("DKIM-Signature: v=1; b=sig\r\nFrom: a@example.com\r\nTo: b@example.com\r\n\r\nhello\r\n")
	meta := crypto.Metadata{ID: "msg-dup-1", From: "a@example.com", To: "b@example.com", TS: 1735280000000}
	enc, err := crypto.EncryptEnvelope(&priv.PublicKey, meta, rawEmail)
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}

	// 1. Successful delivery + dedup hit
	fd := &fakeDeliverer{}
	p := New(priv, st, fd)

	res1 := p.ProcessEncrypted(context.Background(), ChannelR2, enc)
	if res1.Err != nil || res1.Duplicate || fd.calls != 1 {
		t.Fatalf("first delivery failed: res=%+v calls=%d", res1, fd.calls)
	}
	wantPrefix := "X-Relay-Channel: r2\r\nX-Relay-ID: msg-dup-1\r\n"
	if !bytes.Equal(fd.lastMsg, append([]byte(wantPrefix), rawEmail...)) {
		t.Fatal("delivered bytes did not match prefix + unmodified original email")
	}

	res2 := p.ProcessEncrypted(context.Background(), ChannelIMAP, enc)
	if !res2.Duplicate || res2.Err != nil || fd.calls != 1 {
		t.Fatalf("expected duplicate hit without LMTP call: res=%+v calls=%d", res2, fd.calls)
	}

	// 2. Temp error (4xx) must NOT record as delivered
	encTemp, _ := crypto.EncryptEnvelope(&priv.PublicKey, crypto.Metadata{ID: "msg-4xx", From: "a@example.com", To: "b@example.com"}, rawEmail)
	fd.err = &lmtp.TempError{Code: 451, Msg: "try later"}
	resTemp := p.ProcessEncrypted(context.Background(), ChannelR2, encTemp)
	if !resTemp.TempErr || resTemp.PermErr {
		t.Fatalf("expected TempErr, got %+v", resTemp)
	}
	if ok, _ := st.IsDelivered("msg-4xx"); ok {
		t.Fatal("4xx message must not be marked delivered")
	}

	// 3. Perm error (5xx) records failed
	encPerm, _ := crypto.EncryptEnvelope(&priv.PublicKey, crypto.Metadata{ID: "msg-5xx", From: "a@example.com", To: "b@example.com"}, rawEmail)
	fd.err = &lmtp.PermError{Code: 550, Msg: "user unknown"}
	resPerm := p.ProcessEncrypted(context.Background(), ChannelR2, encPerm)
	if !resPerm.PermErr || resPerm.TempErr {
		t.Fatalf("expected PermErr, got %+v", resPerm)
	}

	// 4. Corrupted ciphertext returns PermErr
	resBad := p.ProcessEncrypted(context.Background(), ChannelR2, []byte("not-an-mrl1-envelope"))
	if !resBad.PermErr {
		t.Fatalf("expected PermErr for corrupted envelope, got %+v", resBad)
	}
}

func TestPipelinePlainIDAndFallbackRecipient(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	fd := &fakeDeliverer{}
	p := New(priv, st, fd)

	rawWithID := []byte("From: Alice <alice@example.com>\r\nTo: bob@example.com\r\nMessage-ID: <abc-123@example.com>\r\n\r\nplain\r\n")
	res := p.ProcessPlain(context.Background(), rawWithID, "override@example.com")
	if res.Err != nil || res.ID != "abc-123@example.com" || fd.lastTo != "override@example.com" || fd.lastFrom != "alice@example.com" {
		t.Fatalf("unexpected plain result: res=%+v from=%q to=%q", res, fd.lastFrom, fd.lastTo)
	}

	// Without Message-ID => sha256:<hex>
	rawNoID := []byte("From: alice@example.com\r\nDelivered-To: delivered@example.com\r\n\r\nno id\r\n")
	res2 := p.ProcessPlain(context.Background(), rawNoID, "")
	if res2.Err != nil || !strings.HasPrefix(res2.ID, "sha256:") || fd.lastTo != "delivered@example.com" {
		t.Fatalf("unexpected plain fallback result: res=%+v to=%q", res2, fd.lastTo)
	}
}
