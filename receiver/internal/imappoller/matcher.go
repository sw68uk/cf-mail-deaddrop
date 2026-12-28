package imappoller

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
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
			if err == nil && len(nested) > 0 {
				out = append(out, nested...)
			}
			continue
		}

		if strings.HasSuffix(strings.ToLower(part.FileName()), ".enc") {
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
