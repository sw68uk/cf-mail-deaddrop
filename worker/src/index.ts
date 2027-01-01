import { authorizeRequest } from "./auth.ts";
import { getWorkerConfig } from "./config.ts";
import { encryptEnvelope, importRsaPublicKeyFromPem } from "./crypto.ts";
import { ringDoorbell } from "./doorbell.ts";
import { appendEvent, loadStatus } from "./events.ts";
import type {
  EmailMessageLike,
  Env,
  ExecutionContextLike,
  R2BucketLike,
  R2ObjectMeta,
} from "./types.ts";
import { renderDebugUI } from "./ui.ts";

async function readAllBytes(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.byteLength > 0) {
      chunks.push(value);
      total += value.byteLength;
    }
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function listAllPrefix(bucket: R2BucketLike, prefix: string, maxPages = 10): Promise<R2ObjectMeta[]> {
  const items: R2ObjectMeta[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < maxPages; i++) {
    const res = await bucket.list({ prefix, limit: 50, cursor });
    items.push(...res.objects);
    if (!res.truncated || !res.cursor) break;
    cursor = res.cursor;
  }
  return items;
}

function extractMsgId(key: string, meta?: Record<string, string>): string {
  if (meta?.id) return meta.id;
  const base = key.split("/").pop() ?? key;
  const noExt = base.replace(/\.enc$/i, "");
  const dash = noExt.indexOf("-");
  return dash >= 0 ? noExt.slice(dash + 1) : noExt;
}

export async function handleEmail(
  message: EmailMessageLike,
  env: Env,
  ctx: ExecutionContextLike,
): Promise<void> {
  const msgId = crypto.randomUUID();
  const ts = Date.now();
  const key = `pending/${ts}-${msgId}.enc`;

  const [publicKey, rawEmail] = await Promise.all([
    importRsaPublicKeyFromPem(env.RSA_PUBLIC_KEY_PEM),
    readAllBytes(message.raw),
  ]);

  const encrypted = await encryptEnvelope(
    publicKey,
    {
      id: msgId,
      from: message.from,
      to: message.to,
      ts,
    },
    rawEmail,
  );

  await env.MAIL_BUCKET.put(key, encrypted, {
    customMetadata: {
      id: msgId,
      alerted: "false",
    },
    httpMetadata: {
      contentType: "application/octet-stream",
    },
  });

  console.log(`email stored key=${key} id=${msgId} size=${encrypted.byteLength}B`);

  // Best-effort event recording and doorbell push; never reject to avoid bouncing incoming mail.
  ctx.waitUntil(
    (async () => {
      try {
        await appendEvent(env.MAIL_BUCKET, {
          ts,
          type: "email_received",
          id: msgId,
          size: encrypted.byteLength,
          ok: true,
        });
      } catch {
        // Silent failure by design
      }

      try {
        const result = await ringDoorbell(env);
        if (result.ok) {
          console.log(`doorbell ok mode=${result.mode} status=${result.status} latency=${result.latency_ms}ms id=${msgId}`);
        } else {
          console.warn(`doorbell failed mode=${result.mode} status=${result.status ?? "-"} latency=${result.latency_ms}ms id=${msgId} err=${result.error ?? "unknown"}`);
        }
        await appendEvent(
          env.MAIL_BUCKET,
          {
            ts: result.ts,
            type: "doorbell",
            id: msgId,
            ok: result.ok,
            status: result.status,
            latency_ms: result.latency_ms,
            detail: result.error,
          },
          result,
        );
      } catch {
        // Silent failure by design
      }
    })(),
  );
}

export async function handleScheduled(
  env: Env,
  nowMs: number = Date.now(),
): Promise<{ relayed: number; alerted: number; skipped: number }> {
  const cfg = getWorkerConfig(env);
  const cutoffMs = nowMs - cfg.fallbackDelayMinutes * 60_000;
  const relayFrom = env.RELAY_FROM?.trim() ?? "";
  const fallbackTo = env.FALLBACK_EMAIL?.trim() ?? "";

  let relayed = 0;
  let alerted = 0;
  let skipped = 0;

  if (!relayFrom || !fallbackTo) {
    return { relayed, alerted, skipped };
  }

  const pending = await listAllPrefix(env.MAIL_BUCKET, "pending/", 5);
  for (const objMeta of pending) {
    if (objMeta.uploaded.getTime() > cutoffMs) {
      skipped++;
      continue;
    }

    const msgId = extractMsgId(objMeta.key, objMeta.customMetadata);
    const suffix = objMeta.key.slice("pending/".length);

    if (objMeta.size > cfg.fallbackMaxBytes) {
      if (objMeta.customMetadata?.alerted === "true") {
        skipped++;
        continue;
      }
      const alertText = [
        `An encrypted email object in R2 pending/ exceeded the fallback relay size limit and remains queued for the primary R2 channel.`,
        ``,
        `Message ID: ${msgId}`,
        `Size: ${objMeta.size} bytes (limit: ${cfg.fallbackMaxBytes} bytes)`,
        `Uploaded: ${objMeta.uploaded.toISOString()}`,
      ].join("\n");
      await env.OUTBOUND_MAIL.send({
        from: relayFrom,
        to: fallbackTo,
        subject: `[Relay Alert] Oversized pending object [${msgId}]`,
        text: alertText,
      });

      const fullObj = await env.MAIL_BUCKET.get(objMeta.key);
      if (fullObj) {
        const bytes = await fullObj.arrayBuffer();
        await env.MAIL_BUCKET.put(objMeta.key, bytes, {
          customMetadata: {
            ...(objMeta.customMetadata ?? {}),
            id: msgId,
            alerted: "true",
          },
          httpMetadata: { contentType: "application/octet-stream" },
        });
      }

      await appendEvent(env.MAIL_BUCKET, {
        ts: nowMs,
        type: "fallback_alert",
        id: msgId,
        size: objMeta.size,
        ok: true,
        detail: `exceeded ${cfg.fallbackMaxBytes} bytes`,
      });
      console.warn(`scheduled oversized alert sent id=${msgId} size=${objMeta.size}B limit=${cfg.fallbackMaxBytes}B`);
      alerted++;
      continue;
    }

    if (relayed >= cfg.fallbackBatchLimit) {
      skipped++;
      continue;
    }

    const fullObj = await env.MAIL_BUCKET.get(objMeta.key);
    if (!fullObj) {
      skipped++;
      continue;
    }
    const encBytes = new Uint8Array(await fullObj.arrayBuffer());
    const filename = `${msgId}.enc`;

    await env.OUTBOUND_MAIL.send({
      from: relayFrom,
      to: fallbackTo,
      subject: `Relay [${msgId}]`,
      text: `Encrypted mail relay payload attached (${encBytes.byteLength} bytes).`,
      attachments: [
        {
          content: encBytes,
          filename,
          type: "application/octet-stream",
          disposition: "attachment",
        },
      ],
    });

    await env.MAIL_BUCKET.put(`relayed/${suffix}`, encBytes, {
      customMetadata: {
        ...(objMeta.customMetadata ?? {}),
        id: msgId,
        relayed_at: String(nowMs),
      },
      httpMetadata: { contentType: "application/octet-stream" },
    });
    await env.MAIL_BUCKET.delete(objMeta.key);

    await appendEvent(env.MAIL_BUCKET, {
      ts: nowMs,
      type: "fallback_relayed",
      id: msgId,
      size: encBytes.byteLength,
      ok: true,
    });
    console.log(`scheduled relayed id=${msgId} size=${encBytes.byteLength}B -> relayed/${suffix}`);
    relayed++;
  }

  return { relayed, alerted, skipped };
}

function formatLocalDateTime(tsMs: number, timeZone: string): string {
  const formatted = new Intl.DateTimeFormat("sv-SE", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(new Date(tsMs));
  return `${formatted} (${timeZone})`;
}

export async function handleFetch(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const isApi = url.pathname.startsWith("/api/");
  const cfg = getWorkerConfig(env);

  // When ENABLE_WEB_UI="true", allow browser Basic Auth on /api/* so the single
  // native browser login popup works seamlessly for dashboard actions.
  // When ENABLE_WEB_UI="false", /api/* accepts Bearer tokens only.
  const allowBasic = !isApi || cfg.enableWebUI;
  const auth = await authorizeRequest(request, env, allowBasic);
  if (!auth.ok) {
    return auth.response;
  }

  if (url.pathname === "/api/stats" && request.method === "GET") {
    const [pending, relayed, failed, statusDoc] = await Promise.all([
      listAllPrefix(env.MAIL_BUCKET, "pending/", 10),
      listAllPrefix(env.MAIL_BUCKET, "relayed/", 10),
      listAllPrefix(env.MAIL_BUCKET, "failed/", 10),
      loadStatus(env.MAIL_BUCKET),
    ]);

    const body = {
      counts: {
        pending: pending.length,
        relayed: relayed.length,
        failed: failed.length,
      },
      pending_objects: pending.map((o) => ({
        id: extractMsgId(o.key, o.customMetadata),
        key: o.key,
        size: o.size,
        uploaded: o.uploaded.toISOString(),
        alerted: o.customMetadata?.alerted === "true",
      })),
      events: statusDoc.events,
      last_doorbell: statusDoc.last_doorbell ?? null,
    };

    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  }

  if (url.pathname === "/api/probe-doorbell" && request.method === "POST") {
    const result = await ringDoorbell(env);
    if (!result.ok && result.error) {
      console.warn(`probe-doorbell failed mode=${result.mode} status=${result.status ?? "-"} latency=${result.latency_ms}ms err=${result.error}`);
    }
    await appendEvent(
      env.MAIL_BUCKET,
      {
        ts: result.ts,
        type: "doorbell",
        ok: result.ok,
        status: result.status,
        latency_ms: result.latency_ms,
        detail: result.error ?? "probe",
      },
      result,
    );
    const respBody = {
      ts: result.ts,
      mode: result.mode,
      ok: result.ok,
      status: result.status,
      latency_ms: result.latency_ms,
      error: result.ok
        ? undefined
        : result.status
          ? `unexpected HTTP ${result.status}`
          : "doorbell request failed",
    };
    return new Response(JSON.stringify(respBody), {
      status: 200,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  }

  if (url.pathname === "/api/send-test-email" && request.method === "POST") {
    const testFrom = env.TEST_EMAIL_FROM?.trim() ?? "";
    const testTo = env.TEST_EMAIL_TO?.trim() ?? "";
    if (!testFrom || !testTo) {
      return new Response(
        JSON.stringify({ ok: false, error: "TEST_EMAIL_FROM and TEST_EMAIL_TO must be configured" }),
        {
          status: 400,
          headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
        },
      );
    }

    const ts = Date.now();
    const testId = `test-${crypto.randomUUID()}`;
    const formattedTime = formatLocalDateTime(ts, cfg.timeZone);
    const subject = `[cf-mail-deaddrop Test] ${formattedTime}`;
    const text = [
      "This is an automated test email sent from cf-mail-deaddrop Worker.",
      "",
      `Sent At: ${formattedTime}`,
      `Test ID: ${testId}`,
    ].join("\n");

    try {
      await env.OUTBOUND_MAIL.send({
        from: testFrom,
        to: testTo,
        subject,
        text,
      });
      await appendEvent(env.MAIL_BUCKET, {
        ts,
        type: "test_email",
        id: testId,
        ok: true,
        detail: formattedTime,
      });
      console.log(`test email sent id=${testId} at=${formattedTime}`);
      return new Response(
        JSON.stringify({ ok: true, id: testId, sent_at: ts, formatted_time: formattedTime }),
        {
          status: 200,
          headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
        },
      );
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      console.warn(`test email failed id=${testId} err=${errMsg}`);
      try {
        await appendEvent(env.MAIL_BUCKET, {
          ts,
          type: "test_email",
          id: testId,
          ok: false,
          detail: "send test email failed",
        });
      } catch {
        // Silent failure by design
      }
      return new Response(
        JSON.stringify({ ok: false, id: testId, error: "send test email failed" }),
        {
          status: 502,
          headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
        },
      );
    }
  }

  if (isApi) {
    return new Response(JSON.stringify({ error: "not found" }), {
      status: 404,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  }

  if (!cfg.enableWebUI) {
    return new Response("Not Found", {
      status: 404,
      headers: { "Cache-Control": "no-store" },
    });
  }

  if (url.pathname === "/" && request.method === "GET") {
    return new Response(renderDebugUI(), {
      status: 200,
      headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
    });
  }

  return new Response("Not Found", {
    status: 404,
    headers: { "Cache-Control": "no-store" },
  });
}

export default {
  email(message: EmailMessageLike, env: Env, ctx: ExecutionContextLike): Promise<void> {
    return handleEmail(message, env, ctx);
  },
  scheduled(_event: unknown, env: Env, ctx: ExecutionContextLike): void {
    ctx.waitUntil(handleScheduled(env));
  },
  fetch(request: Request, env: Env): Promise<Response> {
    return handleFetch(request, env);
  },
};
