/**
 * Encode arbitrary bytes to base64 wrapped at 76 characters per CRLF line (RFC 2045).
 */
export function encodeBase64Wrapped(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    let binary = "";
    for (let j = 0; j < slice.length; j++) {
      binary += String.fromCharCode(slice[j]);
    }
    parts.push(binary);
  }
  const b64 = btoa(parts.join(""));
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 76) {
    lines.push(b64.slice(i, i + 76));
  }
  return lines.join("\r\n");
}

function rfcDate(tsMs: number): string {
  return new Date(tsMs).toUTCString();
}

/**
 * Build a standards-compliant RFC 5322 multipart/mixed email carrying the encrypted
 * .enc payload as an application/octet-stream base64 attachment.
 */
export function buildRelayMimeMessage(params: {
  from: string;
  to: string;
  msgId: string;
  encryptedBytes: Uint8Array;
  nowMs?: number;
}): string {
  const nowMs = params.nowMs ?? Date.now();
  const boundary = `----=_Relay_${params.msgId.replace(/[^a-zA-Z0-9]/g, "")}`;
  const filename = `${params.msgId}.enc`;
  const b64 = encodeBase64Wrapped(params.encryptedBytes);

  return [
    `From: ${params.from}`,
    `To: ${params.to}`,
    `Subject: Relay [${params.msgId}]`,
    `Date: ${rfcDate(nowMs)}`,
    `Message-ID: <relay-${params.msgId}@cf-mail-deaddrop>`,
    `MIME-Version: 1.0`,
    `Content-Type: multipart/mixed; boundary="${boundary}"`,
    ``,
    `--${boundary}`,
    `Content-Type: text/plain; charset="utf-8"`,
    `Content-Transfer-Encoding: 7bit`,
    ``,
    `Encrypted mail relay payload attached (${params.encryptedBytes.byteLength} bytes).`,
    ``,
    `--${boundary}`,
    `Content-Type: application/octet-stream; name="${filename}"`,
    `Content-Transfer-Encoding: base64`,
    `Content-Disposition: attachment; filename="${filename}"`,
    ``,
    b64,
    ``,
    `--${boundary}--`,
    ``,
  ].join("\r\n");
}

/**
 * Build a lightweight plaintext alert email when an object exceeds FALLBACK_MAX_BYTES.
 * Contains metadata only — never email content.
 */
export function buildOversizedAlertMessage(params: {
  from: string;
  to: string;
  msgId: string;
  sizeBytes: number;
  maxBytes: number;
  uploadedAt: Date;
  nowMs?: number;
}): string {
  const nowMs = params.nowMs ?? Date.now();
  return [
    `From: ${params.from}`,
    `To: ${params.to}`,
    `Subject: [Relay Alert] Oversized pending object [${params.msgId}]`,
    `Date: ${rfcDate(nowMs)}`,
    `Message-ID: <alert-${params.msgId}@cf-mail-deaddrop>`,
    `MIME-Version: 1.0`,
    `Content-Type: text/plain; charset="utf-8"`,
    `Content-Transfer-Encoding: 7bit`,
    ``,
    `An encrypted email object in R2 pending/ exceeded the fallback relay size limit and remains queued for the primary R2 channel.`,
    ``,
    `Message ID: ${params.msgId}`,
    `Size: ${params.sizeBytes} bytes (limit: ${params.maxBytes} bytes)`,
    `Uploaded: ${params.uploadedAt.toISOString()}`,
    ``,
  ].join("\r\n");
}
