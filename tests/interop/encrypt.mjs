import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { encryptEnvelope, importRsaPublicKeyFromPem } from "../../worker/src/crypto.ts";

/**
 * Generates an RSA-4096 keypair (or uses an existing public key PEM path if provided),
 * encrypts a raw .eml fixture containing non-ASCII UTF-8 text, binary attachment bytes,
 * and mixed CRLF/LF line endings using worker/src/crypto.ts, and writes the artifacts
 * into the specified output directory.
 *
 * Usage:
 *   node tests/interop/encrypt.mjs <outDir>
 */
const outDir = process.argv[2];
if (!outDir) {
  console.error("usage: node tests/interop/encrypt.mjs <outDir>");
  process.exit(1);
}
fs.mkdirSync(outDir, { recursive: true });

const { publicKey: pubPem, privateKey: privPem } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 4096,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const rawChunks = [
  Buffer.from(
    [
      "From: 发件人 <sender@example.com>",
      "To: recv@example.com",
      "Subject: =?UTF-8?B?6Lez6K+t6KiA5LqS6YCa5rWL6K+V?=",
      "MIME-Version: 1.0",
      'Content-Type: multipart/mixed; boundary="BOUNDARY123"',
      "",
      "--BOUNDARY123",
      "Content-Type: text/plain; charset=UTF-8",
      "",
      "你好，这是一封跨语言 TS→Go 加密互通测试邮件！🚀",
      "mixed-lf-line\nsecond-line-crlf",
      "--BOUNDARY123",
      'Content-Type: application/octet-stream; name="附件-test.bin"',
      "Content-Transfer-Encoding: binary",
      'Content-Disposition: attachment; filename="附件-test.bin"',
      "",
      "",
    ].join("\r\n"),
    "utf8",
  ),
  // Raw binary bytes including NUL and 0xFF
  Buffer.from([0x00, 0x01, 0x02, 0x7f, 0x80, 0xfe, 0xff, 0x0d, 0x0a, 0x2e, 0x0d, 0x0a]),
  Buffer.from("\r\n--BOUNDARY123--\r\n", "utf8"),
];
const rawEmail = new Uint8Array(Buffer.concat(rawChunks));

const meta = {
  id: crypto.randomUUID(),
  from: "sender@example.com",
  to: "recv@example.com",
  ts: Date.now(),
};

const webPubKey = await importRsaPublicKeyFromPem(pubPem);
const encrypted = await encryptEnvelope(webPubKey, meta, rawEmail);

fs.writeFileSync(path.join(outDir, "private.pem"), privPem, { mode: 0o600 });
fs.writeFileSync(path.join(outDir, "public.pem"), pubPem, { mode: 0o644 });
fs.writeFileSync(path.join(outDir, "message.eml"), rawEmail);
fs.writeFileSync(path.join(outDir, "message.enc"), encrypted);
fs.writeFileSync(path.join(outDir, "meta.json"), JSON.stringify(meta));
console.log(`interop artifacts written to ${outDir} (enc=${encrypted.byteLength}B, raw=${rawEmail.byteLength}B)`);
