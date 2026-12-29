package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	// Magic is the fixed 4-byte ASCII header for the MRL1 envelope format.
	Magic        = "MRL1"
	headerLength = 6  // 4-byte magic + 2-byte uint16 BE key length
	ivLength     = 12 // AES-256-GCM nonce length
	aesKeyLength = 32 // AES-256 key length
	gcmTagLength = 16 // AES-GCM authentication tag length
)

// Metadata contains envelope attributes encrypted alongside the raw email.
type Metadata struct {
	ID   string `json:"id"`
	From string `json:"from"`
	To   string `json:"to"`
	TS   int64  `json:"ts"`
}

// EncryptEnvelope encrypts metadata and raw email bytes into the MRL1 binary format.
func EncryptEnvelope(pub *rsa.PublicKey, meta Metadata, rawEmail []byte) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("crypto: nil RSA public key")
	}

	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal metadata: %w", err)
	}
	if uint64(len(metaBytes)) > math.MaxUint32 {
		return nil, fmt.Errorf("crypto: metadata too large: %d bytes", len(metaBytes))
	}
	const maxPlaintextBytes = 256 * 1024 * 1024 // 256 MiB bound prevents allocation overflow
	plaintextLen := uint64(4) + uint64(len(metaBytes)) + uint64(len(rawEmail))
	if plaintextLen > maxPlaintextBytes {
		return nil, fmt.Errorf("crypto: plaintext too large: %d bytes", plaintextLen)
	}

	plaintext := make([]byte, int(plaintextLen))
	binary.BigEndian.PutUint32(plaintext[0:4], uint32(len(metaBytes)))
	copy(plaintext[4:], metaBytes)
	copy(plaintext[4+len(metaBytes):], rawEmail)

	aesKey := make([]byte, aesKeyLength)
	if _, err := io.ReadFull(rand.Reader, aesKey); err != nil {
		return nil, fmt.Errorf("crypto: generate AES key: %w", err)
	}
	iv := make([]byte, ivLength)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, fmt.Errorf("crypto: generate GCM nonce: %w", err)
	}

	encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, aesKey, nil)
	if err != nil {
		return nil, fmt.Errorf("crypto: RSA-OAEP encrypt key: %w", err)
	}
	if len(encKey) > math.MaxUint16 {
		return nil, fmt.Errorf("crypto: encrypted key length %d exceeds uint16 max", len(encKey))
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("crypto: new AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: new GCM: %w", err)
	}
	ciphertext := gcm.Seal(nil, iv, plaintext, nil)

	out := make([]byte, headerLength+len(encKey)+ivLength+len(ciphertext))
	copy(out[0:4], Magic)
	binary.BigEndian.PutUint16(out[4:6], uint16(len(encKey)))
	copy(out[headerLength:], encKey)
	copy(out[headerLength+len(encKey):], iv)
	copy(out[headerLength+len(encKey)+ivLength:], ciphertext)
	return out, nil
}

// DecryptEnvelope verifies and decrypts an MRL1 binary envelope, returning the
// metadata and the exact unmodified raw email bytes.
func DecryptEnvelope(priv *rsa.PrivateKey, data []byte) (*Metadata, []byte, error) {
	if priv == nil {
		return nil, nil, errors.New("crypto: nil RSA private key")
	}
	if len(data) < headerLength {
		return nil, nil, fmt.Errorf("crypto: envelope truncated: %d bytes", len(data))
	}
	if !bytes.Equal(data[0:4], []byte(Magic)) {
		return nil, nil, fmt.Errorf("crypto: invalid magic %q", string(data[0:4]))
	}

	keyLen := int(binary.BigEndian.Uint16(data[4:6]))
	expectedKeyLen := priv.Size()
	if keyLen != expectedKeyLen {
		return nil, nil, fmt.Errorf("crypto: encrypted key length %d does not match private key size %d", keyLen, expectedKeyLen)
	}

	minTotal := headerLength + keyLen + ivLength + gcmTagLength
	if len(data) < minTotal {
		return nil, nil, fmt.Errorf("crypto: envelope too short: got %d, want at least %d", len(data), minTotal)
	}

	encKey := data[headerLength : headerLength+keyLen]
	iv := data[headerLength+keyLen : headerLength+keyLen+ivLength]
	ciphertext := data[headerLength+keyLen+ivLength:]

	aesKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, encKey, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: RSA-OAEP decrypt key: %w", err)
	}
	if len(aesKey) != aesKeyLength {
		return nil, nil, fmt.Errorf("crypto: unexpected AES key length: %d", len(aesKey))
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: new AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: new GCM: %w", err)
	}

	plaintext, err := gcm.Open(nil, iv, ciphertext, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: AES-GCM decrypt: %w", err)
	}

	if len(plaintext) < 4 {
		return nil, nil, fmt.Errorf("crypto: plaintext payload truncated: %d bytes", len(plaintext))
	}
	metaLen := uint64(binary.BigEndian.Uint32(plaintext[0:4]))
	if 4+metaLen > uint64(len(plaintext)) {
		return nil, nil, fmt.Errorf("crypto: metadata length %d exceeds payload length %d", metaLen, len(plaintext)-4)
	}

	metaBytes := plaintext[4 : 4+metaLen]
	var meta Metadata
	dec := json.NewDecoder(bytes.NewReader(metaBytes))
	if err := dec.Decode(&meta); err != nil {
		return nil, nil, fmt.Errorf("crypto: invalid metadata JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, nil, errors.New("crypto: trailing data after metadata JSON")
	}

	raw := make([]byte, len(plaintext)-int(4+metaLen))
	copy(raw, plaintext[4+metaLen:])
	return &meta, raw, nil
}
