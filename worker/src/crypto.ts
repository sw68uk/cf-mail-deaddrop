export const ENVELOPE_MAGIC = "MRL1";
const MAGIC_BYTES = new Uint8Array([0x4d, 0x52, 0x4c, 0x31]); // "MRL1"
const IV_LENGTH = 12;
const HEADER_LENGTH = 6; // 4-byte magic + 2-byte uint16 BE key length
const AES_KEY_BITS = 256;

const textEncoder = new TextEncoder();

export interface EnvelopeMetadata {
  id: string;
  from: string;
  to: string;
  ts: number;
}

/**
 * Decode a PEM-encoded SPKI public key into a DER ArrayBuffer.
 */
export function decodeBase64Pem(pem: string): ArrayBuffer {
  const normalized = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, "")
    .replace(/-----END PUBLIC KEY-----/g, "")
    .replace(/\s+/g, "");

  if (normalized.length === 0) {
    throw new Error("empty PEM public key");
  }

  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

/**
 * Import an RSA SPKI public key for RSA-OAEP (SHA-256) key wrapping.
 */
export async function importRsaPublicKeyFromPem(pem: string): Promise<CryptoKey> {
  const der = decodeBase64Pem(pem);
  return crypto.subtle.importKey(
    "spki",
    der,
    {
      name: "RSA-OAEP",
      hash: "SHA-256",
    },
    false,
    ["encrypt"],
  );
}

/**
 * Encrypt raw email bytes and envelope metadata using the MRL1 binary format:
 *   [0..4]       "MRL1"
 *   [4..6]       uint16 BE length K of RSA-OAEP(SHA-256) encrypted AES-256 key
 *   [6..6+K]     encrypted AES key
 *   [6+K..18+K]  12-byte AES-256-GCM IV
 *   [18+K..end]  AES-256-GCM ciphertext + 16-byte auth tag
 *
 * Plaintext payload before AES-GCM encryption:
 *   [0..4]       uint32 BE length M of UTF-8 JSON metadata
 *   [4..4+M]     UTF-8 JSON metadata
 *   [4+M..end]   unmodified raw email bytes
 */
export async function encryptEnvelope(
  publicKey: CryptoKey,
  meta: EnvelopeMetadata,
  rawEmail: Uint8Array,
): Promise<Uint8Array> {
  const metaBytes = textEncoder.encode(JSON.stringify(meta));
  const plaintext = new Uint8Array(4 + metaBytes.byteLength + rawEmail.byteLength);
  new DataView(plaintext.buffer).setUint32(0, metaBytes.byteLength, false);
  plaintext.set(metaBytes, 4);
  plaintext.set(rawEmail, 4 + metaBytes.byteLength);

  const aesKeyBytes = crypto.getRandomValues(new Uint8Array(AES_KEY_BITS / 8));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

  const aesKey = await crypto.subtle.importKey(
    "raw",
    aesKeyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );

  const [encryptedKeyBuf, ciphertextBuf] = await Promise.all([
    crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, aesKeyBytes),
    crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, plaintext),
  ]);

  const encryptedKey = new Uint8Array(encryptedKeyBuf);
  const ciphertext = new Uint8Array(ciphertextBuf);

  if (encryptedKey.byteLength > 0xffff) {
    throw new Error(`encrypted key length ${encryptedKey.byteLength} exceeds uint16 max`);
  }

  const out = new Uint8Array(
    HEADER_LENGTH + encryptedKey.byteLength + IV_LENGTH + ciphertext.byteLength,
  );
  out.set(MAGIC_BYTES, 0);
  new DataView(out.buffer).setUint16(4, encryptedKey.byteLength, false);
  out.set(encryptedKey, HEADER_LENGTH);
  out.set(iv, HEADER_LENGTH + encryptedKey.byteLength);
  out.set(ciphertext, HEADER_LENGTH + encryptedKey.byteLength + IV_LENGTH);

  return out;
}
