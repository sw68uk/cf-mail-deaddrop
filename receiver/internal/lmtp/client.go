package lmtp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

// TempError represents a transient LMTP failure (4xx, network, timeout) that should be retried.
type TempError struct {
	Code int
	Msg  string
	Err  error
}

func (e *TempError) Error() string {
	if e.Code > 0 {
		return fmt.Sprintf("lmtp temp error %d: %s", e.Code, e.Msg)
	}
	return fmt.Sprintf("lmtp temp error: %v", e.Err)
}

func (e *TempError) Unwrap() error { return e.Err }

// PermError represents a permanent LMTP rejection (5xx) that should not be retried.
type PermError struct {
	Code int
	Msg  string
}

func (e *PermError) Error() string {
	return fmt.Sprintf("lmtp perm error %d: %s", e.Code, e.Msg)
}

// IsTempError reports whether err is a transient LMTP error.
func IsTempError(err error) bool {
	var te *TempError
	return errors.As(err, &te)
}

// IsPermError reports whether err is a permanent LMTP rejection.
func IsPermError(err error) bool {
	var pe *PermError
	return errors.As(err, &pe)
}

// Client delivers messages to a local LMTP server over TCP.
type Client struct {
	Addr        string
	Hostname    string
	Timeout     time.Duration
	DataTimeout time.Duration
}

// NewClient creates a Client targeting host:port.
func NewClient(host string, port int) *Client {
	return &Client{
		Addr:        net.JoinHostPort(host, strconv.Itoa(port)),
		Hostname:    "cf-mail-deaddrop.local",
		Timeout:     15 * time.Second,
		DataTimeout: 120 * time.Second,
	}
}

// Probe connects to the LMTP server, performs LHLO + QUIT, and returns the latency.
func (c *Client) Probe(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	conn, err := c.dial(ctx)
	if err != nil {
		return time.Since(start), &TempError{Err: err}
	}
	defer conn.Close()

	br := bufio.NewReader(conn)
	if err := c.applyDeadline(ctx, conn, c.timeout()); err != nil {
		return time.Since(start), &TempError{Err: err}
	}

	if code, msg, err := readResponse(br); err != nil {
		return time.Since(start), &TempError{Err: err}
	} else if code != 220 {
		return time.Since(start), classifyCode(code, msg)
	}

	if err := writeCmd(conn, "LHLO %s", c.hostname()); err != nil {
		return time.Since(start), &TempError{Err: err}
	}
	if code, msg, err := readResponse(br); err != nil {
		return time.Since(start), &TempError{Err: err}
	} else if code != 250 {
		return time.Since(start), classifyCode(code, msg)
	}

	_ = writeCmd(conn, "QUIT")
	_, _, _ = readResponse(br)
	return time.Since(start), nil
}

// Deliver executes a standard LMTP session (LHLO -> MAIL FROM -> RCPT TO -> DATA -> QUIT).
func (c *Client) Deliver(ctx context.Context, from, to string, rawMessage []byte) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return &TempError{Err: err}
	}
	defer conn.Close()

	br := bufio.NewReader(conn)
	if err := c.applyDeadline(ctx, conn, c.timeout()); err != nil {
		return &TempError{Err: err}
	}

	// 1. Greeting
	if code, msg, err := readResponse(br); err != nil {
		return &TempError{Err: err}
	} else if code != 220 {
		return classifyCode(code, msg)
	}

	// 2. LHLO
	if err := writeCmd(conn, "LHLO %s", c.hostname()); err != nil {
		return &TempError{Err: err}
	}
	if code, msg, err := readResponse(br); err != nil {
		return &TempError{Err: err}
	} else if code != 250 {
		return classifyCode(code, msg)
	}

	// 3. MAIL FROM
	if err := writeCmd(conn, "MAIL FROM:<%s>", sanitizeAddr(from)); err != nil {
		return &TempError{Err: err}
	}
	if code, msg, err := readResponse(br); err != nil {
		return &TempError{Err: err}
	} else if code != 250 {
		return classifyCode(code, msg)
	}

	// 4. RCPT TO (accept any 2xx such as 250 or 251 per RFC 5321)
	if err := writeCmd(conn, "RCPT TO:<%s>", sanitizeAddr(to)); err != nil {
		return &TempError{Err: err}
	}
	if code, msg, err := readResponse(br); err != nil {
		return &TempError{Err: err}
	} else if code < 200 || code >= 300 {
		return classifyCode(code, msg)
	}

	// 5. DATA
	if err := writeCmd(conn, "DATA"); err != nil {
		return &TempError{Err: err}
	}
	if code, msg, err := readResponse(br); err != nil {
		return &TempError{Err: err}
	} else if code != 354 {
		return classifyCode(code, msg)
	}

	// Extend deadline for body transfer and synchronous server-side DATA processing
	// (spam filter / DNSBL / antivirus / Sieve) so we don't time out just before 250 OK.
	if err := c.applyDeadline(ctx, conn, c.dataTimeout()); err != nil {
		return &TempError{Err: err}
	}

	// Dot-stuff, normalize bare LF/CR to CRLF (RFC 5321 §2.3.8 & SMTP smuggling defense),
	// and terminate with CRLF.CRLF. Pure-CRLF messages remain byte-identical.
	stuffed := dotStuff(rawMessage)
	if _, err := conn.Write(stuffed); err != nil {
		return &TempError{Err: err}
	}
	if !bytes.HasSuffix(stuffed, []byte("\r\n")) {
		if _, err := conn.Write([]byte("\r\n")); err != nil {
			return &TempError{Err: err}
		}
	}
	if _, err := conn.Write([]byte(".\r\n")); err != nil {
		return &TempError{Err: err}
	}

	// Per-recipient LMTP response: invariant is a single RCPT TO above, so read
	// exactly one status line (accept any 2xx such as 250 or 251 per RFC 2033/5321).
	if code, msg, err := readResponse(br); err != nil {
		return &TempError{Err: err}
	} else if code < 200 || code >= 300 {
		return classifyCode(code, msg)
	}

	_ = c.applyDeadline(ctx, conn, 5*time.Second)
	_ = writeCmd(conn, "QUIT")
	_, _, _ = readResponse(br)
	return nil
}

func (c *Client) hostname() string {
	if c.Hostname != "" {
		return c.Hostname
	}
	return "cf-mail-deaddrop.local"
}

func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 15 * time.Second
}

func (c *Client) dataTimeout() time.Duration {
	if c.DataTimeout > 0 {
		return c.DataTimeout
	}
	return 120 * time.Second
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: c.timeout()}
	return d.DialContext(ctx, "tcp", c.Addr)
}

func (c *Client) applyDeadline(ctx context.Context, conn net.Conn, d time.Duration) error {
	deadline := time.Now().Add(d)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	return conn.SetDeadline(deadline)
}

func writeCmd(conn net.Conn, format string, args ...any) error {
	cmd := fmt.Sprintf(format, args...) + "\r\n"
	_, err := conn.Write([]byte(cmd))
	return err
}

func readResponse(br *bufio.Reader) (int, string, error) {
	var code int
	var lines []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return 0, "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			return 0, line, fmt.Errorf("malformed LMTP response: %q", line)
		}
		parsed, err := strconv.Atoi(line[:3])
		if err != nil {
			return 0, line, fmt.Errorf("invalid LMTP status code in %q", line)
		}
		if code != 0 && parsed != code {
			return 0, line, fmt.Errorf("mismatched multiline LMTP status codes: %d vs %d", code, parsed)
		}
		code = parsed
		if len(line) > 4 {
			lines = append(lines, line[4:])
		}
		// Multiline responses use '-' at index 3; final line uses ' ' or ends at len==3.
		if len(line) == 3 || line[3] != '-' {
			break
		}
	}
	return code, strings.Join(lines, " | "), nil
}

func classifyCode(code int, msg string) error {
	if code >= 500 && code < 600 {
		return &PermError{Code: code, Msg: msg}
	}
	return &TempError{Code: code, Msg: msg}
}

func sanitizeAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" || addr == "<>" {
		return ""
	}
	if strings.ContainsAny(addr, " \t<") {
		if parsed, err := mail.ParseAddress(addr); err == nil {
			addr = parsed.Address
		}
	}
	addr = strings.TrimPrefix(addr, "<")
	addr = strings.TrimSuffix(addr, ">")
	addr = strings.ReplaceAll(addr, "\r", "")
	addr = strings.ReplaceAll(addr, "\n", "")
	return addr
}

// dotStuff enforces RFC 5321 §2.3.8 CRLF line endings and §4.5.2 transparency
// (doubling any '.' at the beginning of a line), preventing both bare-LF
// rejections and bare-CR/LF SMTP smuggling while keeping standard CRLF emails
// completely byte-identical.
func dotStuff(data []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(data) + 16)
	atLineStart := true
	for i := 0; i < len(data); i++ {
		b := data[i]
		if b == '\r' {
			out.WriteString("\r\n")
			if i+1 < len(data) && data[i+1] == '\n' {
				i++
			}
			atLineStart = true
			continue
		}
		if b == '\n' {
			out.WriteString("\r\n")
			atLineStart = true
			continue
		}
		if atLineStart && b == '.' {
			out.WriteByte('.')
		}
		out.WriteByte(b)
		atLineStart = false
	}
	return out.Bytes()
}
