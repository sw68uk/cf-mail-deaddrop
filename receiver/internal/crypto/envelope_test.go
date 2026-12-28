package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"testing"
)

func generateTestKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d key: %v", bits, err)
	}
	return priv
}

func makeEnvelopeWithPlaintext(t *testing.T, pub *rsa.PublicKey, plaintext []byte) []byte {
	t.Helper()
	aesKey := make([]byte, aesKeyLength)
	iv := make([]byte, ivLength)
	if _, err := rand.Read(aesKey); err != nil {
		t.Fatalf("rand.Read aesKey: %v", err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatalf("rand.Read iv: %v", err)
	}
	encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, aesKey, nil)
	if err != nil {
		t.Fatalf("EncryptOAEP: %v", err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	ct := gcm.Seal(nil, iv, plaintext, nil)
	out := make([]byte, headerLength+len(encKey)+ivLength+len(ct))
	copy(out[0:4], Magic)
	binary.BigEndian.PutUint16(out[4:6], uint16(len(encKey)))
	copy(out[headerLength:], encKey)
	copy(out[headerLength+len(encKey):], iv)
	copy(out[headerLength+len(encKey)+ivLength:], ct)
	return out
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	priv2048 := generateTestKey(t, 2048)
	priv4096 := generateTestKey(t, 4096)

	large := make([]byte, 1024*1024)
	if _, err := rand.Read(large); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	allBytes := make([]byte, 256)
	for i := range allBytes {
		allBytes[i] = byte(i)
	}

	cases := []struct {
		name string
		priv *rsa.PrivateKey
		meta Metadata
		raw  []byte
	}{
		{
			name: "rsa2048-empty",
			priv: priv2048,
			meta: Metadata{ID: "id-empty", From: "a@example.com", To: "b@example.com", TS: 1735280000000},
			raw:  []byte{},
		},
		{
			name: "rsa2048-single-byte",
			priv: priv2048,
			meta: Metadata{ID: "id-one", From: "a@example.com", To: "b@example.com", TS: 1735280000001},
			raw:  []byte{0x00},
		},
		{
			name: "rsa2048-utf8-emoji-special-json",
			priv: priv2048,
			meta: Metadata{ID: `id-"quoted"-\slash`, From: `sender+tag@例え.jp`, To: `recv"1@example.com`, TS: 1735280000002},
			raw:  []byte("Subject: =?UTF-8?B?5rWL6K+V?=\r\n\r\n你好，世界！🚀\nmixed-lf\r\n.\r\n"),
		},
		{
			name: "rsa2048-all-byte-values",
			priv: priv2048,
			meta: Metadata{ID: "id-all-bytes", From: "a@example.com", To: "b@example.com", TS: 1735280000003},
			raw:  allBytes,
		},
		{
			name: "rsa4096-utf8-and-crlf",
			priv: priv4096,
			meta: Metadata{ID: "id-4096-utf8", From: "sender@example.com", To: "recv@example.com", TS: 1735280000004},
			raw:  []byte("From: a@example.com\r\nTo: b@example.com\r\n\r\nRSA-4096 正文测试\r\n"),
		},
		{
			name: "rsa4096-1mb-binary",
			priv: priv4096,
			meta: Metadata{ID: "id-4096-large", From: "a@example.com", To: "b@example.com", TS: 1735280000005},
			raw:  large,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := EncryptEnvelope(&tc.priv.PublicKey, tc.meta, tc.raw)
			if err != nil {
				t.Fatalf("EncryptEnvelope: %v", err)
			}

			// Verify outer header invariants
			if string(enc[0:4]) != Magic {
				t.Fatalf("bad magic: got %q, want %q", string(enc[0:4]), Magic)
			}
			gotK := int(binary.BigEndian.Uint16(enc[4:6]))
			if gotK != tc.priv.Size() {
				t.Fatalf("unexpected K: got %d, want %d", gotK, tc.priv.Size())
			}

			gotMeta, gotRaw, err := DecryptEnvelope(tc.priv, enc)
			if err != nil {
				t.Fatalf("DecryptEnvelope: %v", err)
			}
			if *gotMeta != tc.meta {
				t.Fatalf("metadata mismatch: got %+v, want %+v", *gotMeta, tc.meta)
			}
			if !bytes.Equal(gotRaw, tc.raw) {
				t.Fatalf("raw email mismatch: got %d bytes, want %d bytes", len(gotRaw), len(tc.raw))
			}

			// Returned raw slice must be independent of caller mutating encrypted input
			enc[len(enc)-1] ^= 0xff
			if !bytes.Equal(gotRaw, tc.raw) {
				t.Fatal("mutating encrypted buffer affected decrypted raw slice")
			}
		})
	}
}

func TestEncryptIsNonDeterministic(t *testing.T) {
	priv := generateTestKey(t, 2048)
	meta := Metadata{ID: "same-id", From: "a@example.com", To: "b@example.com", TS: 1735280000000}
	raw := []byte("identical raw email content\r\n")

	enc1, err := EncryptEnvelope(&priv.PublicKey, meta, raw)
	if err != nil {
		t.Fatalf("EncryptEnvelope 1: %v", err)
	}
	enc2, err := EncryptEnvelope(&priv.PublicKey, meta, raw)
	if err != nil {
		t.Fatalf("EncryptEnvelope 2: %v", err)
	}

	k := priv.Size()
	if bytes.Equal(enc1[headerLength:headerLength+k], enc2[headerLength:headerLength+k]) {
		t.Fatal("encrypted AES keys must differ across calls")
	}
	if bytes.Equal(enc1[headerLength+k:headerLength+k+ivLength], enc2[headerLength+k:headerLength+k+ivLength]) {
		t.Fatal("GCM IVs must differ across calls")
	}
	if bytes.Equal(enc1[headerLength+k+ivLength:], enc2[headerLength+k+ivLength:]) {
		t.Fatal("ciphertexts must differ across calls")
	}
}

func TestEncryptDecryptRandomLengths(t *testing.T) {
	priv := generateTestKey(t, 2048)
	for i := 0; i < 50; i++ {
		nBig, err := rand.Int(rand.Reader, big.NewInt(4096))
		if err != nil {
			t.Fatalf("rand.Int: %v", err)
		}
		raw := make([]byte, int(nBig.Int64()))
		if _, err := rand.Read(raw); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		meta := Metadata{ID: "rand", From: "a@example.com", To: "b@example.com", TS: int64(i)}
		enc, err := EncryptEnvelope(&priv.PublicKey, meta, raw)
		if err != nil {
			t.Fatalf("iter %d EncryptEnvelope: %v", i, err)
		}
		gotMeta, gotRaw, err := DecryptEnvelope(priv, enc)
		if err != nil {
			t.Fatalf("iter %d DecryptEnvelope: %v", i, err)
		}
		if *gotMeta != meta || !bytes.Equal(gotRaw, raw) {
			t.Fatalf("iter %d round-trip mismatch (len=%d)", i, len(raw))
		}
	}
}

func TestDecryptWithWrongKeyFails(t *testing.T) {
	privA := generateTestKey(t, 2048)
	privB := generateTestKey(t, 2048)
	meta := Metadata{ID: "wrong-key", From: "a@example.com", To: "b@example.com", TS: 1735280000000}

	enc, err := EncryptEnvelope(&privA.PublicKey, meta, []byte("secret\r\n"))
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}
	if _, _, err := DecryptEnvelope(privB, enc); err == nil {
		t.Fatal("expected error when decrypting with a different RSA private key")
	}
}

func TestNilKeysRejected(t *testing.T) {
	if _, err := EncryptEnvelope(nil, Metadata{}, []byte("x")); err == nil {
		t.Fatal("expected error for nil public key")
	}
	if _, _, err := DecryptEnvelope(nil, []byte("MRL1\x00\x00")); err == nil {
		t.Fatal("expected error for nil private key")
	}
}

func TestDecryptEnvelopeRejectsMalformed(t *testing.T) {
	priv := generateTestKey(t, 2048)
	meta := Metadata{ID: "neg-1", From: "a@example.com", To: "b@example.com", TS: 1735280000000}
	valid, err := EncryptEnvelope(&priv.PublicKey, meta, []byte("hello world\r\n"))
	if err != nil {
		t.Fatalf("EncryptEnvelope: %v", err)
	}
	k := priv.Size()

	t.Run("bad-magic", func(t *testing.T) {
		for _, badMagic := range []string{"MRL0", "MRL2", "\x00\x00\x00\x00", "XXXX"} {
			bad := bytes.Clone(valid)
			copy(bad[0:4], badMagic)
			if _, _, err := DecryptEnvelope(priv, bad); err == nil {
				t.Fatalf("expected error for invalid magic %q", badMagic)
			}
		}
	})

	t.Run("truncated-envelope", func(t *testing.T) {
		cutoffs := []int{0, 1, 3, 4, 5, headerLength, headerLength + k - 1, headerLength + k, headerLength + k + ivLength - 1, headerLength + k + ivLength + gcmTagLength - 1}
		for _, n := range cutoffs {
			if _, _, err := DecryptEnvelope(priv, valid[:n]); err == nil {
				t.Fatalf("expected error for truncated envelope len=%d", n)
			}
		}
	})

	t.Run("wrong-key-length", func(t *testing.T) {
		for _, badK := range []uint16{0, uint16(k - 1), uint16(k + 1), 0xffff} {
			bad := bytes.Clone(valid)
			binary.BigEndian.PutUint16(bad[4:6], badK)
			if _, _, err := DecryptEnvelope(priv, bad); err == nil {
				t.Fatalf("expected error for mismatched key length K=%d", badK)
			}
		}
	})

	t.Run("tampered-encrypted-key", func(t *testing.T) {
		bad := bytes.Clone(valid)
		bad[headerLength+10] ^= 0x01
		if _, _, err := DecryptEnvelope(priv, bad); err == nil {
			t.Fatal("expected error for tampered encrypted AES key")
		}
	})

	t.Run("tampered-iv", func(t *testing.T) {
		bad := bytes.Clone(valid)
		bad[headerLength+k] ^= 0x01
		if _, _, err := DecryptEnvelope(priv, bad); err == nil {
			t.Fatal("expected error for tampered IV")
		}
	})

	t.Run("tampered-ciphertext-body", func(t *testing.T) {
		bad := bytes.Clone(valid)
		bad[headerLength+k+ivLength] ^= 0x01
		if _, _, err := DecryptEnvelope(priv, bad); err == nil {
			t.Fatal("expected error for tampered ciphertext body")
		}
	})

	t.Run("tampered-auth-tag", func(t *testing.T) {
		bad := bytes.Clone(valid)
		bad[len(bad)-1] ^= 0x01
		if _, _, err := DecryptEnvelope(priv, bad); err == nil {
			t.Fatal("expected error for tampered auth tag")
		}
	})

	t.Run("trailing-byte", func(t *testing.T) {
		bad := append(bytes.Clone(valid), 0x42)
		if _, _, err := DecryptEnvelope(priv, bad); err == nil {
			t.Fatal("expected error for trailing byte appended to envelope")
		}
	})

	t.Run("truncated-plaintext-header", func(t *testing.T) {
		for _, n := range []int{0, 1, 3} {
			if _, _, err := DecryptEnvelope(priv, makeEnvelopeWithPlaintext(t, &priv.PublicKey, make([]byte, n))); err == nil {
				t.Fatalf("expected error for plaintext length %d < 4", n)
			}
		}
	})

	t.Run("metadata-length-out-of-bounds", func(t *testing.T) {
		for _, badM := range []uint32{9999, 0xffffffff} {
			badLen := make([]byte, 8)
			binary.BigEndian.PutUint32(badLen[0:4], badM)
			if _, _, err := DecryptEnvelope(priv, makeEnvelopeWithPlaintext(t, &priv.PublicKey, badLen)); err == nil {
				t.Fatalf("expected error for out-of-bounds metadata length M=%d", badM)
			}
		}
	})

	t.Run("invalid-and-trailing-json", func(t *testing.T) {
		badPayloads := []string{
			"{bad!",
			`{"id":"1"}trailing`,
			`[]`,
			`"just-a-string"`,
			``,
		}
		for _, payload := range badPayloads {
			pt := make([]byte, 4+len(payload))
			binary.BigEndian.PutUint32(pt[0:4], uint32(len(payload)))
			copy(pt[4:], payload)
			if _, _, err := DecryptEnvelope(priv, makeEnvelopeWithPlaintext(t, &priv.PublicKey, pt)); err == nil {
				t.Fatalf("expected error for malformed metadata JSON %q", payload)
			}
		}
	})
}
