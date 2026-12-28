package imappoller

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
)

// MatchesSender checks whether the From header email address matches allowedSenders.
// Empty or "*" matches all senders. Otherwise, allowedSenders is a comma-separated
// list matched case-insensitively against the parsed email address.
func MatchesSender(fromHeader, allowedSenders string) bool {
	trimmed := strings.TrimSpace(allowedSenders)
	if trimmed == "" || trimmed == "*" {
		return true
	}

	addr, err := mail.ParseAddress(fromHeader)
	if err != nil {
		return false
	}
	sender := strings.ToLower(strings.TrimSpace(addr.Address))
	for _, entry := range strings.Split(trimmed, ",") {
		cand := strings.ToLower(strings.TrimSpace(entry))
		if cand == "*" {
			return true
		}
		if cand != "" && cand == sender {
			return true
		}
	}
	return false
}

// ExtractEncAttachments parses a raw RFC 5322 email and extracts any attachments
// whose filename ends with ".enc" (case-insensitive).
func ExtractEncAttachments(rawEmail []byte) ([][]byte, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(rawEmail))
	if err != nil {
		return nil, err
	}
	return extractFromPart(msg.Header.Get("Content-Type"), msg.Body)
}

func extractFromPart(contentType string, body io.Reader) ([][]byte, error) {
	if contentType == "" {
		return nil, nil
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, nil
	}
	if !strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
		return nil, nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, nil
	}

	var out [][]byte
	mr := multipart.NewReader(body, boundary)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}

		partCT := part.Header.Get("Content-Type")
		partMT, _, _ := mime.ParseMediaType(partCT)
		if strings.HasPrefix(strings.ToLower(partMT), "multipart/") {
			nested, err := extractFromPart(partCT, part)
			if len(nested) > 0 {
				out = append(out, nested...)
			}
			if err != nil {
				return out, err
			}
			continue
		}

		if strings.HasSuffix(strings.ToLower(extractPartFileName(part)), ".enc") {
			rawPart, err := io.ReadAll(part)
			if err != nil {
				return out, err
			}
			cte := strings.ToLower(strings.TrimSpace(part.Header.Get("Content-Transfer-Encoding")))
			if cte == "base64" {
				cleaned := strings.Map(func(r rune) rune {
					if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
						return -1
					}
					return r
				}, string(rawPart))
				decoded, err := base64.StdEncoding.DecodeString(cleaned)
				if err != nil {
					return out, err
				}
				out = append(out, decoded)
			} else {
				out = append(out, rawPart)
			}
		}
	}
	return out, nil
}

// extractPartFileName returns the attachment filename, handling standard
// Content-Disposition/Content-Type parameters as well as RFC 2231 numbered
// continuations (e.g. filename*0="...enc") emitted by Cloudflare's structured
// send_email API that Go's stdlib Part.FileName() skips.
func extractPartFileName(part *multipart.Part) string {
	if name := part.FileName(); name != "" {
		return name
	}
	for _, header := range []struct {
		raw   string
		param string
	}{
		{part.Header.Get("Content-Disposition"), "filename"},
		{part.Header.Get("Content-Type"), "name"},
	} {
		if name := parseRFC2231Continuation(header.raw, header.param); name != "" {
			return name
		}
	}
	return ""
}

func parseRFC2231Continuation(headerVal, base string) string {
	if headerVal == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(headerVal)
	if err != nil {
		return ""
	}
	if v := params[base]; v != "" {
		return v
	}
	prefix := base + "*"
	var buf strings.Builder
	for i := 0; ; i++ {
		idx := strconv.Itoa(i)
		if v, ok := params[prefix+idx]; ok {
			buf.WriteString(v)
			continue
		}
		if v, ok := params[prefix+idx+"*"]; ok {
			if i == 0 {
				if q1 := strings.IndexByte(v, '\''); q1 >= 0 {
					if q2 := strings.IndexByte(v[q1+1:], '\''); q2 >= 0 {
						v = v[q1+1+q2+1:]
					}
				}
			}
			if decoded, err := url.PathUnescape(v); err == nil {
				buf.WriteString(decoded)
			} else {
				buf.WriteString(v)
			}
			continue
		}
		break
	}
	return buf.String()
}
