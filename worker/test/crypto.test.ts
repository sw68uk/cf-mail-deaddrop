import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it } from "node:test";
import {
  ENVELOPE_MAGIC,
  decodeBase64Pem,
  encryptEnvelope,
  importRsaPublicKeyFromPem,
} from "../src/crypto.ts";

function decryptWithNode(privPem: string, env: Uint8Array) {
  const buf = Buffer.from(env);
  assert.equal(buf.subarray(0, 4).toString("ascii"), ENVELOPE_MAGIC);
  const keyLen = buf.readUInt16BE(4);
  const encKey = buf.subarray(6, 6 + keyLen);
  const iv = buf.subarray(6 + keyLen, 18 + keyLen);
  const ctAndTag = buf.subarray(18 + keyLen);
  assert.ok(ctAndTag.length >= 16);

  const aesKey = crypto.privateDecrypt(
    {
      key: privPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    encKey,
  );
  const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, iv);
  decipher.setAuthTag(ctAndTag.subarray(ctAndTag.length - 16));
  const pt = Buffer.concat([
    decipher.update(ctAndTag.subarray(0, ctAndTag.length - 16)),
    decipher.final(),
  ]);
  const metaLen = pt.readUInt32BE(0);
  const meta = JSON.parse(pt.subarray(4, 4 + metaLen).toString("utf8"));
  const raw = new Uint8Array(pt.subarray(4 + metaLen));
  return { keyLen, meta, raw };
}

describe("worker crypto (MRL1)", () => {
  const { publicKey: pubPem, privateKey: privPem } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 4096,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  it("rejects empty PEM input", () => {
    assert.throws(() => decodeBase64Pem(""));
    assert.throws(() =>
      decodeBase64Pem("-----BEGIN PUBLIC KEY-----\n  \n-----END PUBLIC KEY-----"),
    );
  });

  it("accepts PEM with extra whitespace and CRLF", async () => {
    const crlfPem = pubPem.replace(/\n/g, "\r\n  ");
    const key = await importRsaPublicKeyFromPem(crlfPem);
    assert.equal(key.algorithm.name, "RSA-OAEP");
  });

  it("round-trips empty, UTF-8, special JSON chars, all bytes, and 1MB payload", async () => {
    const key = await importRsaPublicKeyFromPem(pubPem);
    const allBytes = new Uint8Array(256);
    for (let i = 0; i < 256; i++) allBytes[i] = i;
    const large = new Uint8Array(crypto.randomBytes(1024 * 1024));

    const cases = [
      {
        name: "empty",
        meta: { id: "id-empty", from: "a@example.com", to: "b@example.com", ts: 1735280000000 },
        raw: new Uint8Array(0),
      },
      {
        name: "utf8-special-json",
        meta: {
          id: 'id-"quoted"-\\slash',
          from: "sender+tag@例え.jp",
          to: "recv@example.com",
          ts: 1735280000001,
        },
        raw: new TextEncoder().encode("Subject: 中文主题\r\n\r\n正文 🚀\nmixed-lf\r\n.\r\n"),
      },
      {
        name: "all-bytes",
        meta: { id: "id-bytes", from: "a@example.com", to: "b@example.com", ts: 1735280000002 },
        raw: allBytes,
      },
      {
        name: "1mb-random",
        meta: { id: "id-large", from: "a@example.com", to: "b@example.com", ts: 1735280000003 },
        raw: large,
      },
    ];

    for (const tc of cases) {
      const enc = await encryptEnvelope(key, tc.meta, tc.raw);
      const { keyLen, meta, raw } = decryptWithNode(privPem, enc);
      assert.equal(keyLen, 512, tc.name);
      assert.deepEqual(meta, tc.meta, tc.name);
      assert.deepEqual(raw, tc.raw, tc.name);
    }
  });

  it("produces unique encrypted key, IV, and ciphertext on repeated calls", async () => {
    const key = await importRsaPublicKeyFromPem(pubPem);
    const meta = { id: "same", from: "a@example.com", to: "b@example.com", ts: 1735280000000 };
    const raw = new TextEncoder().encode("identical body\r\n");

    const enc1 = await encryptEnvelope(key, meta, raw);
    const enc2 = await encryptEnvelope(key, meta, raw);
    assert.notDeepEqual(enc1.subarray(6, 518), enc2.subarray(6, 518));
    assert.notDeepEqual(enc1.subarray(518, 530), enc2.subarray(518, 530));
    assert.notDeepEqual(enc1.subarray(530), enc2.subarray(530));
  });
});
