package lmtp

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
)

func startMockLMTP(t *testing.T, dataCode string, dropOnMail bool, captured *[]byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				_, _ = c.Write([]byte("220 mock-lmtp ready\r\n"))
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					upper := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(upper, "LHLO"):
						_, _ = c.Write([]byte("250-mock-lmtp\r\n250 PIPELINING\r\n"))
					case strings.HasPrefix(upper, "MAIL FROM"):
						if dropOnMail {
							return
						}
						_, _ = c.Write([]byte("250 Ok\r\n"))
					case strings.HasPrefix(upper, "RCPT TO"):
						_, _ = c.Write([]byte("250 Ok\r\n"))
					case upper == "DATA":
						_, _ = c.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
						var body bytes.Buffer
						for {
							dl, err := br.ReadString('\n')
							if err != nil {
								return
							}
							if dl == ".\r\n" || dl == ".\n" {
								break
							}
							if strings.HasPrefix(dl, "..") {
								dl = dl[1:]
							}
							body.WriteString(dl)
						}
						if captured != nil {
							*captured = body.Bytes()
						}
						_, _ = c.Write([]byte(dataCode + "\r\n"))
					case upper == "QUIT":
						_, _ = c.Write([]byte("221 Bye\r\n"))
						return
					default:
						_, _ = c.Write([]byte("500 Unknown command\r\n"))
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestDeliverSuccessAndDotStuffing(t *testing.T) {
	var received []byte
	addr := startMockLMTP(t, "250 2.0.0 Ok", false, &received)

	client := &Client{Addr: addr, Hostname: "test-host"}
	if _, err := client.Probe(context.Background()); err != nil {
		t.Fatalf("Probe: %v", err)
	}

	raw := []byte("Subject: Test\r\n\r\nline1\r\n.\r\n..double\r\nline2\r\n")
	if err := client.Deliver(context.Background(), "a@example.com", "b@example.com", raw); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if !bytes.Equal(received, raw) {
		t.Fatalf("dot-stuffing round-trip mismatch:\ngot:  %q\nwant: %q", string(received), string(raw))
	}
}

func TestDeliverErrorClassification(t *testing.T) {
	t.Run("451-temp-error", func(t *testing.T) {
		addr := startMockLMTP(t, "451 4.3.0 Temporary failure", false, nil)
		err := (&Client{Addr: addr}).Deliver(context.Background(), "a@example.com", "b@example.com", []byte("hi\r\n"))
		if !IsTempError(err) {
			t.Fatalf("expected TempError, got %v", err)
		}
	})

	t.Run("550-perm-error", func(t *testing.T) {
		addr := startMockLMTP(t, "550 5.1.1 User unknown", false, nil)
		err := (&Client{Addr: addr}).Deliver(context.Background(), "a@example.com", "b@example.com", []byte("hi\r\n"))
		if !IsPermError(err) {
			t.Fatalf("expected PermError, got %v", err)
		}
	})

	t.Run("disconnect-temp-error", func(t *testing.T) {
		addr := startMockLMTP(t, "250 Ok", true, nil)
		err := (&Client{Addr: addr}).Deliver(context.Background(), "a@example.com", "b@example.com", []byte("hi\r\n"))
		if !IsTempError(err) {
			t.Fatalf("expected TempError on disconnect, got %v", err)
		}
	})
}

func TestDotStuffAndSanitizeAddrAndMultilineMismatch(t *testing.T) {
	// Bare CR/LF smuggling defense + leading dot
	in := []byte(".start\nbare-lf\r.\r\nbare-cr-end\r")
	got := string(dotStuff(in))
	want := "..start\r\nbare-lf\r\n..\r\nbare-cr-end\r\n"
	if got != want {
		t.Fatalf("dotStuff mismatch:\ngot:  %q\nwant: %q", got, want)
	}

	// Display-name address extraction & bounce <>
	if got := sanitizeAddr(`Alice <alice@example.com>`); got != "alice@example.com" {
		t.Fatalf("sanitizeAddr display name = %q", got)
	}
	if got := sanitizeAddr("<>"); got != "" {
		t.Fatalf("sanitizeAddr bounce = %q", got)
	}

	// Multiline status code mismatch rejected
	br := bufio.NewReader(strings.NewReader("250-first\r\n450 mismatch\r\n"))
	if _, _, err := readResponse(br); err == nil {
		t.Fatal("expected error for mismatched multiline status codes")
	}
}
