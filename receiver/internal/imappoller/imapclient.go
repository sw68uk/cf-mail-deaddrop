package imappoller

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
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
// TCP connect, TLS handshake, and LOGIN are strictly bounded by ctx and defaultIMAPTimeout.
func DefaultDialer(ctx context.Context, cfg configstore.IMAPConfig) (Client, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	existsCh := make(chan struct{}, 1)

	dialCtx, cancel := context.WithTimeout(ctx, defaultIMAPTimeout)
	defer cancel()

	tlsDialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: defaultIMAPTimeout},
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

	// Ensure LOGIN cannot hang indefinitely even if the server accepts TLS and stalls.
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
	stopCancel()
	// Clear deadline so subsequent long-lived IDLE sessions are not terminated prematurely.
	_ = conn.SetDeadline(time.Time{})

	return &goIMAPClient{client: c, conn: conn, existsCh: existsCh}, nil
}

func (g *goIMAPClient) SupportsIDLE() bool {
	return g.client.Caps().Has(imap.CapIdle)
}

func (g *goIMAPClient) SelectFolder(ctx context.Context, folder string) error {
	opCtx, cancel := context.WithTimeout(ctx, defaultIMAPTimeout)
	defer cancel()
	if deadline, ok := opCtx.Deadline(); ok {
		_ = g.conn.SetDeadline(deadline)
		defer func() { _ = g.conn.SetDeadline(time.Time{}) }()
	}
	stop := context.AfterFunc(opCtx, func() { _ = g.conn.Close() })
	defer stop()

	_, err := g.client.Select(folder, nil).Wait()
	return err
}

func (g *goIMAPClient) FetchAllPEEK(ctx context.Context) ([]MailboxMessage, error) {
	opCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if deadline, ok := opCtx.Deadline(); ok {
		_ = g.conn.SetDeadline(deadline)
		defer func() { _ = g.conn.SetDeadline(time.Time{}) }()
	}
	stop := context.AfterFunc(opCtx, func() { _ = g.conn.Close() })
	defer stop()

	searchData, err := g.client.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
	if err != nil {
		return nil, err
	}
	uids := searchData.AllUIDs()
	if len(uids) == 0 {
		return nil, nil
	}

	var seqSet imap.UIDSet
	seqSet.AddNum(uids...)

	// Strictly use BODY.PEEK[] (Peek: true) so reading never marks messages \Seen.
	fetchOpts := &imap.FetchOptions{
		UID: true,
		BodySection: []*imap.FetchItemBodySection{
			{Peek: true},
		},
	}
	fetchCmd := g.client.Fetch(seqSet, fetchOpts)
	defer fetchCmd.Close()

	var msgs []MailboxMessage
	for {
		item := fetchCmd.Next()
		if item == nil {
			break
		}
		var uid imap.UID
		var raw []byte
		for {
			data := item.Next()
			if data == nil {
				break
			}
			switch v := data.(type) {
			case imapclient.FetchItemDataUID:
				uid = v.UID
			case imapclient.FetchItemDataBodySection:
				b, err := io.ReadAll(v.Literal)
				if err != nil {
					return msgs, err
				}
				raw = b
			}
		}
		if uid > 0 && len(raw) > 0 {
			msgs = append(msgs, MailboxMessage{UID: uint32(uid), Raw: raw})
		}
	}
	if err := fetchCmd.Close(); err != nil {
		return msgs, err
	}
	return msgs, nil
}

func (g *goIMAPClient) MarkRead(_ context.Context, uid uint32) error {
	var set imap.UIDSet
	set.AddNum(imap.UID(uid))
	flags := &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Silent: true,
		Flags:  []imap.Flag{imap.FlagSeen},
	}
	return g.client.Store(set, flags, nil).Close()
}

func (g *goIMAPClient) DeleteAndExpunge(_ context.Context, uid uint32) error {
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
	return g.client.Expunge().Close()
}

func (g *goIMAPClient) Move(_ context.Context, uid uint32, archiveFolder string) error {
	if archiveFolder == "" {
		archiveFolder = "Archive"
	}
	// Best-effort auto-create destination mailbox if missing.
	_ = g.client.Create(archiveFolder, nil).Wait()

	var set imap.UIDSet
	set.AddNum(imap.UID(uid))
	_, err := g.client.Move(set, archiveFolder).Wait()
	return err
}

func (g *goIMAPClient) Idle(ctx context.Context, maxDuration time.Duration, onExists func()) error {
	idleCmd, err := g.client.Idle()
	if err != nil {
		return err
	}
	defer func() { _ = idleCmd.Close() }()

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
	err := g.client.Close()
	if g.conn != nil {
		_ = g.conn.Close()
	}
	return err
}
