package imappoller

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/configstore"
)

const defaultIMAPTimeout = 10 * time.Second

type goIMAPClient struct {
	client   *imapclient.Client
	conn     net.Conn
	mu       sync.Mutex
	existsCh chan struct{}
}

// DefaultDialer connects to an IMAP server over TLS (SSL) using go-imap/v2.
// TCP connect, TLS handshake, greeting, LOGIN, and initial CAPABILITY are
// strictly bounded by ctx and defaultIMAPTimeout.
func DefaultDialer(ctx context.Context, cfg configstore.IMAPConfig) (Client, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	existsCh := make(chan struct{}, 1)

	dialCtx, cancel := context.WithTimeout(ctx, defaultIMAPTimeout)
	defer cancel()

	tlsDialer := &tls.Dialer{
		NetDialer: &net.Dialer{
			Timeout:   defaultIMAPTimeout,
			KeepAlive: 30 * time.Second,
		},
		Config: &tls.Config{
			ServerName: cfg.Host,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"imap"},
		},
	}
	conn, err := tlsDialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("imap tls dial %s: %w", addr, err)
	}

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = conn.Close()
	})

	opts := &imapclient.Options{
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{
			Mailbox: func(data *imapclient.UnilateralDataMailbox) {
				if data != nil && data.NumMessages != nil {
					log.Printf("imappoller: IDLE mailbox update (exists=%d)", *data.NumMessages)
					select {
					case existsCh <- struct{}{}:
					default:
					}
				}
			},
		},
	}

	c := imapclient.New(conn, opts)
	if err := c.WaitGreeting(); err != nil {
		stopCancel()
		_ = c.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("imap greeting: %w", err)
	}
	if err := c.Login(cfg.Username, cfg.Password).Wait(); err != nil {
		stopCancel()
		_ = c.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("imap login: %w", err)
	}
	// Wait for post-login CAPABILITY refresh to settle before SELECT/IDLE commands
	// to avoid pipelining conflicts on strict IMAP4rev1 servers.
	// Note: intentionally do NOT invoke c.ID() on go-imap/v2@v2.0.0-beta.10 because
	// imapclient/id.go calls dec.ExpectNIL() instead of dec.NIL(), which poisons the
	// decoder and closes the connection on ANY non-NIL `* ID (...)` server response
	// (including Stalwart, Dovecot, QQ, and 163).
	_ = c.Caps()

	stopCancel()
	_ = conn.SetDeadline(time.Time{})

	return &goIMAPClient{client: c, conn: conn, existsCh: existsCh}, nil
}

func (g *goIMAPClient) withDeadline(ctx context.Context, d time.Duration) func() {
	opCtx, cancel := context.WithTimeout(ctx, d)
	if deadline, ok := opCtx.Deadline(); ok {
		_ = g.conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(opCtx, func() { _ = g.conn.Close() })
	return func() {
		stop()
		cancel()
		_ = g.conn.SetDeadline(time.Time{})
	}
}

func (g *goIMAPClient) SupportsIDLE() bool {
	return g.client.Caps().Has(imap.CapIdle)
}

func (g *goIMAPClient) SelectFolder(ctx context.Context, folder string) error {
	done := g.withDeadline(ctx, defaultIMAPTimeout)
	defer done()
	_, err := g.client.Select(folder, nil).Wait()
	return err
}

// ListUIDs returns non-deleted message UIDs in the currently selected mailbox sorted ascending.
func (g *goIMAPClient) ListUIDs(ctx context.Context) ([]uint32, error) {
	done := g.withDeadline(ctx, defaultIMAPTimeout)
	defer done()

	criteria := &imap.SearchCriteria{
		NotFlag: []imap.Flag{imap.FlagDeleted},
	}
	searchData, err := g.client.UIDSearch(criteria, nil).Wait()
	if err != nil {
		return nil, err
	}
	rawUIDs := searchData.AllUIDs()
	if len(rawUIDs) == 0 {
		return nil, nil
	}
	uids := make([]uint32, len(rawUIDs))
	for i, u := range rawUIDs {
		uids[i] = uint32(u)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	return uids, nil
}

// FetchPEEK fetches a single message using BODY.PEEK[] so reading never sets \Seen.
func (g *goIMAPClient) FetchPEEK(ctx context.Context, uid uint32) ([]byte, error) {
	done := g.withDeadline(ctx, 30*time.Second)
	defer done()

	var seqSet imap.UIDSet
	seqSet.AddNum(imap.UID(uid))

	fetchOpts := &imap.FetchOptions{
		UID: true,
		BodySection: []*imap.FetchItemBodySection{
			{Peek: true},
		},
	}
	fetchCmd := g.client.Fetch(seqSet, fetchOpts)
	defer fetchCmd.Close()

	var raw []byte
	for {
		item := fetchCmd.Next()
		if item == nil {
			break
		}
		for {
			data := item.Next()
			if data == nil {
				break
			}
			if v, ok := data.(imapclient.FetchItemDataBodySection); ok {
				b, err := io.ReadAll(v.Literal)
				if err != nil {
					return nil, err
				}
				raw = b
			}
		}
	}
	if err := fetchCmd.Close(); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("imap fetch uid=%d returned empty body", uid)
	}
	return raw, nil
}

func (g *goIMAPClient) MarkRead(ctx context.Context, uid uint32) error {
	done := g.withDeadline(ctx, defaultIMAPTimeout)
	defer done()

	var set imap.UIDSet
	set.AddNum(imap.UID(uid))
	flags := &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Silent: true,
		Flags:  []imap.Flag{imap.FlagSeen},
	}
	return g.client.Store(set, flags, nil).Close()
}

func (g *goIMAPClient) DeleteAndExpunge(ctx context.Context, uid uint32) error {
	done := g.withDeadline(ctx, defaultIMAPTimeout)
	defer done()

	var set imap.UIDSet
	set.AddNum(imap.UID(uid))
	flags := &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Silent: true,
		Flags:  []imap.Flag{imap.FlagDeleted},
	}
	if err := g.client.Store(set, flags, nil).Close(); err != nil {
		return err
	}
	// Prefer UID EXPUNGE (RFC 4315) when advertised so unrelated \Deleted messages stay intact.
	if g.client.Caps().Has(imap.CapUIDPlus) {
		return g.client.UIDExpunge(set).Close()
	}
	return g.client.Expunge().Close()
}

func (g *goIMAPClient) Move(ctx context.Context, uid uint32, archiveFolder string) error {
	done := g.withDeadline(ctx, defaultIMAPTimeout)
	defer done()

	if archiveFolder == "" {
		archiveFolder = "Archive"
	}

	var set imap.UIDSet
	set.AddNum(imap.UID(uid))

	// Separate the MOVE/COPY phase from STORE/EXPUNGE so we ONLY retry after
	// CREATE when the destination mailbox itself rejected MOVE/COPY (NO/TRYCREATE),
	// never duplicating a message after a successful COPY whose EXPUNGE failed.
	if g.client.Caps().Has(imap.CapMove) {
		_, err := g.client.Move(set, archiveFolder).Wait()
		if isIMAPNoError(err) {
			if createErr := g.client.Create(archiveFolder, nil).Wait(); createErr == nil {
				_, err = g.client.Move(set, archiveFolder).Wait()
			}
		}
		return err
	}

	_, err := g.client.Copy(set, archiveFolder).Wait()
	if isIMAPNoError(err) {
		if createErr := g.client.Create(archiveFolder, nil).Wait(); createErr == nil {
			_, err = g.client.Copy(set, archiveFolder).Wait()
		}
	}
	if err != nil {
		return err
	}

	flags := &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Silent: true,
		Flags:  []imap.Flag{imap.FlagDeleted},
	}
	if err := g.client.Store(set, flags, nil).Close(); err != nil {
		return err
	}
	if g.client.Caps().Has(imap.CapUIDPlus) {
		return g.client.UIDExpunge(set).Close()
	}
	return g.client.Expunge().Close()
}

func isIMAPNoError(err error) bool {
	var imapErr *imap.Error
	return errors.As(err, &imapErr) && imapErr.Type == imap.StatusResponseTypeNo
}

func (g *goIMAPClient) Idle(ctx context.Context, maxDuration time.Duration, onExists func()) error {
	idleCmd, err := g.client.Idle()
	if err != nil {
		return err
	}
	defer func() { _ = idleCmd.Close() }()

	// Close the race window where mail arrived between the preceding SyncOnce and entering IDLE.
	if onExists != nil {
		onExists()
	}

	if maxDuration <= 0 {
		maxDuration = DefaultIdleRefresh
	}
	timer := time.NewTimer(maxDuration)
	defer timer.Stop()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- idleCmd.Wait()
	}()

	for {
		select {
		case <-ctx.Done():
			_ = idleCmd.Close()
			return ctx.Err()
		case <-g.existsCh:
			if onExists != nil {
				onExists()
			}
		case <-timer.C:
			_ = idleCmd.Close()
			return <-doneCh
		case err := <-doneCh:
			return err
		}
	}
}

func (g *goIMAPClient) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.client.State() != imap.ConnStateLogout {
		done := g.withDeadline(context.Background(), 2*time.Second)
		_ = g.client.Logout().Wait()
		done()
	}
	err := g.client.Close()
	if g.conn != nil {
		_ = g.conn.Close()
	}
	return err
}
