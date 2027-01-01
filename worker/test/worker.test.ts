import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it } from "node:test";
import { appendEvent, loadStatus, MAX_EVENTS, STATUS_OBJECT_KEY } from "../src/events.ts";
import { handleEmail, handleFetch, handleScheduled } from "../src/index.ts";
import { encodeBase64Wrapped } from "../src/mime.ts";
import type { Env, R2BucketLike, R2ListResult, R2ObjectBody } from "../src/types.ts";

interface StoredObject {
  bytes: Uint8Array;
  uploaded: Date;
  customMetadata?: Record<string, string>;
}

function createMockR2() {
  const store = new Map<string, StoredObject>();
  const bucket: R2BucketLike = {
    async get(key: string): Promise<R2ObjectBody | null> {
      const item = store.get(key);
      if (!item) return null;
      return {
        key,
        size: item.bytes.byteLength,
        uploaded: item.uploaded,
        customMetadata: item.customMetadata ? { ...item.customMetadata } : undefined,
        async arrayBuffer() {
          return item.bytes.slice().buffer;
        },
        async text() {
          return new TextDecoder().decode(item.bytes);
        },
      };
    },
    async put(key, value, options) {
      let bytes: Uint8Array;
      if (value === null) {
        bytes = new Uint8Array(0);
      } else if (typeof value === "string") {
        bytes = new TextEncoder().encode(value);
      } else if (value instanceof ArrayBuffer) {
        bytes = new Uint8Array(value.slice(0));
      } else if (ArrayBuffer.isView(value)) {
        bytes = new Uint8Array(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
      } else {
        throw new Error("unsupported mock value type");
      }
      const existing = store.get(key);
      const uploaded = existing ? existing.uploaded : new Date();
      store.set(key, {
        bytes,
        uploaded,
        customMetadata: options?.customMetadata ? { ...options.customMetadata } : undefined,
      });
      return {
        key,
        size: bytes.byteLength,
        uploaded,
        customMetadata: options?.customMetadata,
      };
    },
    async delete(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) store.delete(k);
    },
    async list(options): Promise<R2ListResult> {
      const prefix = options?.prefix ?? "";
      const limit = options?.limit ?? 1000;
      const matching = [...store.entries()]
        .filter(([k]) => k.startsWith(prefix))
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, item]) => ({
          key,
          size: item.bytes.byteLength,
          uploaded: item.uploaded,
          customMetadata: item.customMetadata ? { ...item.customMetadata } : undefined,
        }));
      const slice = matching.slice(0, limit);
      return {
        objects: slice,
        truncated: matching.length > limit,
      };
    },
  };
  return { bucket, store };
}

function makeStream(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
}

describe("worker handlers", () => {
  const { publicKey: pubPem } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  it("email() stores encrypted .enc in R2 and never throws when doorbell fails", async () => {
    const { bucket, store } = createMockR2();
    const pendingPromises: Promise<unknown>[] = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => {
      throw new Error("doorbell network down");
    };

    try {
      const env: Env = {
        MAIL_BUCKET: bucket,
        OUTBOUND_MAIL: { async send() {} },
        RSA_PUBLIC_KEY_PEM: pubPem,
        DOORBELL_URL: "https://doorbell.example.com/hook/wake",
        WAKE_SECRET: "secret-123",
      };

      const secretBody = "SENSITIVE-BODY-MARKER-DO-NOT-LOG";
      await handleEmail(
        {
          from: "alice@example.com",
          to: "bob@example.com",
          raw: makeStream(new TextEncoder().encode(`Subject: Hi\r\n\r\n${secretBody}\r\n`)),
        },
        env,
        {
          waitUntil(p) {
            pendingPromises.push(p);
          },
        },
      );

      await Promise.all(pendingPromises);

      const pendingKeys = [...store.keys()].filter((k) => k.startsWith("pending/"));
      assert.equal(pendingKeys.length, 1);
      assert.ok(pendingKeys[0].endsWith(".enc"));

      const obj = store.get(pendingKeys[0])!;
      assert.equal(obj.bytes.subarray(0, 4).toString(), "77,82,76,49"); // "MRL1"
      assert.equal(obj.customMetadata?.alerted, "false");
      assert.ok(obj.customMetadata?.id);

      const status = await loadStatus(bucket);
      assert.equal(status.last_doorbell?.ok, false);
      assert.match(status.last_doorbell?.error ?? "", /doorbell network down/);
      const serialized = JSON.stringify(status);
      assert.equal(serialized.includes(secretBody), false);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("scheduled() relays overdue small objects, alerts oversized once, and skips fresh objects", async () => {
    const { bucket, store } = createMockR2();
    const sent: Array<{
      from: string;
      to: string;
      subject: string;
      text: string;
      attachments?: Array<{ content: string | ArrayBuffer | ArrayBufferView; filename: string; type: string; disposition: string }>;
    }> = [];
    const nowMs = Date.UTC(2026, 11, 27, 12, 0, 0);
    const oldDate = new Date(nowMs - 30 * 60_000);
    const freshDate = new Date(nowMs - 5 * 60_000);

    const smallPayload = new Uint8Array([0x4d, 0x52, 0x4c, 0x31, 1, 2, 3, 4, 5]);
    const bigPayload = new Uint8Array(2048);
    bigPayload.fill(0xab);

    store.set("pending/1-fresh.enc", { bytes: smallPayload, uploaded: freshDate, customMetadata: { id: "fresh", alerted: "false" } });
    store.set("pending/2-small.enc", { bytes: smallPayload, uploaded: oldDate, customMetadata: { id: "small", alerted: "false" } });
    store.set("pending/3-big.enc", { bytes: bigPayload, uploaded: oldDate, customMetadata: { id: "big", alerted: "false" } });

    const env: Env = {
      MAIL_BUCKET: bucket,
      OUTBOUND_MAIL: {
        async send(msg) {
          sent.push(msg);
        },
      },
      RSA_PUBLIC_KEY_PEM: pubPem,
      RELAY_FROM: "relay@example.com",
      FALLBACK_EMAIL: "fallback@example.com",
      FALLBACK_DELAY_MINUTES: "20",
      FALLBACK_MAX_BYTES: "1024",
    };

    const run1 = await handleScheduled(env, nowMs);
    assert.deepEqual(run1, { relayed: 1, alerted: 1, skipped: 1 });
    assert.equal(sent.length, 2);

    // Small object moved to relayed/ and removed from pending/
    assert.equal(store.has("pending/2-small.enc"), false);
    assert.equal(store.has("relayed/2-small.enc"), true);

    // Fresh object untouched
    assert.equal(store.has("pending/1-fresh.enc"), true);

    // Big object alerted and stays in pending/ with alerted=true
    assert.equal(store.has("pending/3-big.enc"), true);
    assert.equal(store.get("pending/3-big.enc")?.customMetadata?.alerted, "true");

    // Verify structured relay email contains .enc attachment & expected subject/text
    const relayMsg = sent.find((m) => m.subject === "Relay [small]")!;
    assert.ok(relayMsg);
    assert.ok(relayMsg.text.includes(`${smallPayload.byteLength} bytes`));
    assert.equal(relayMsg.attachments?.length, 1);
    assert.equal(relayMsg.attachments![0].filename, "small.enc");
    assert.equal(relayMsg.attachments![0].type, "application/octet-stream");
    assert.equal(relayMsg.attachments![0].disposition, "attachment");
    assert.deepEqual(relayMsg.attachments![0].content, smallPayload);

    const alertMsg = sent.find((m) => m.subject === "[Relay Alert] Oversized pending object [big]")!;
    assert.ok(alertMsg);
    assert.ok(alertMsg.text.includes("Message ID: big"));

    // Second run: oversized must NOT alert again
    const run2 = await handleScheduled(env, nowMs);
    assert.deepEqual(run2, { relayed: 0, alerted: 0, skipped: 2 });
    assert.equal(sent.length, 2);
  });

  it("fetch() enforces fail-closed 503/401/200 auth and ENABLE_WEB_UI toggle", async () => {
    const { bucket } = createMockR2();
    const baseEnv: Env = {
      MAIL_BUCKET: bucket,
      OUTBOUND_MAIL: { async send() {} },
      RSA_PUBLIC_KEY_PEM: pubPem,
      DOORBELL_URL: "https://doorbell.example.com/hook/wake",
    };

    // Missing WORKER_API_TOKEN => 503
    const r503 = await handleFetch(new Request("https://worker.example.com/api/stats"), baseEnv);
    assert.equal(r503.status, 503);

    const envUIOff: Env = { ...baseEnv, WORKER_API_TOKEN: "tok-secret", ENABLE_WEB_UI: "false" };

    // Wrong token => 401
    const r401 = await handleFetch(
      new Request("https://worker.example.com/api/stats", {
        headers: { Authorization: "Bearer wrong" },
      }),
      envUIOff,
    );
    assert.equal(r401.status, 401);

    // Correct token => 200 JSON stats
    const r200 = await handleFetch(
      new Request("https://worker.example.com/api/stats", {
        headers: { Authorization: "Bearer tok-secret" },
      }),
      envUIOff,
    );
    assert.equal(r200.status, 200);
    const stats = (await r200.json()) as { counts: { pending: number; relayed: number; failed: number } };
    assert.deepEqual(stats.counts, { pending: 0, relayed: 0, failed: 0 });

    // UI disabled => / returns 404 even with valid auth
    const r404UI = await handleFetch(
      new Request("https://worker.example.com/", {
        headers: { Authorization: "Bearer tok-secret" },
      }),
      envUIOff,
    );
    assert.equal(r404UI.status, 404);

    // UI disabled => /api/* rejects Basic Auth (Bearer only)
    const basic = btoa("admin:tok-secret");
    const rBasicOff = await handleFetch(
      new Request("https://worker.example.com/api/stats", {
        headers: { Authorization: `Basic ${basic}` },
      }),
      envUIOff,
    );
    assert.equal(rBasicOff.status, 401);

    // UI enabled => / returns 200 HTML and /api/stats accepts Basic Auth seamlessly
    const envUIOn: Env = { ...envUIOff, ENABLE_WEB_UI: "true" };
    const rUI = await handleFetch(
      new Request("https://worker.example.com/", {
        headers: { Authorization: `Basic ${basic}` },
      }),
      envUIOn,
    );
    assert.equal(rUI.status, 200);
    assert.match(rUI.headers.get("Content-Type") ?? "", /text\/html/);

    const rBasicOn = await handleFetch(
      new Request("https://worker.example.com/api/stats", {
        headers: { Authorization: `Basic ${basic}` },
      }),
      envUIOn,
    );
    assert.equal(rBasicOn.status, 200);
  });

  it("fetch() POST /api/probe-doorbell uses public fetch when DOORBELL_VPC is unbound", async () => {
    const { bucket } = createMockR2();
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response(null, { status: 202 });

    try {
      const env: Env = {
        MAIL_BUCKET: bucket,
        OUTBOUND_MAIL: { async send() {} },
        RSA_PUBLIC_KEY_PEM: pubPem,
        WORKER_API_TOKEN: "tok-secret",
        DOORBELL_URL: "https://doorbell.example.com/hook/wake",
      };
      const resp = await handleFetch(
        new Request("https://worker.example.com/api/probe-doorbell", {
          method: "POST",
          headers: { Authorization: "Bearer tok-secret" },
        }),
        env,
      );
      assert.equal(resp.status, 200);
      const data = (await resp.json()) as { ok: boolean; mode: string; status: number; latency_ms: number };
      assert.equal(data.ok, true);
      assert.equal(data.mode, "public");
      assert.equal(data.status, 202);
      assert.equal(typeof data.latency_ms, "number");
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("doorbell auto-selects DOORBELL_VPC binding when present without touching public fetch", async () => {
    const { bucket } = createMockR2();
    const origFetch = globalThis.fetch;
    let publicCalled = false;
    let vpcCalledUrl = "";
    let vpcWakeHeader = "";

    globalThis.fetch = async () => {
      publicCalled = true;
      return new Response(null, { status: 500 });
    };

    try {
      const vpcEnv: Env = {
        MAIL_BUCKET: bucket,
        OUTBOUND_MAIL: { async send() {} },
        RSA_PUBLIC_KEY_PEM: pubPem,
        WORKER_API_TOKEN: "tok-secret",
        DOORBELL_URL: "http://receiver.internal:8787/hook/wake",
        WAKE_SECRET: "vpc-wake-secret",
        DOORBELL_VPC: {
          async fetch(input, init) {
            vpcCalledUrl = String(input);
            vpcWakeHeader = new Headers(init?.headers).get("X-Wake-Secret") ?? "";
            return new Response(null, { status: 202 });
          },
        },
      };
      const resp = await handleFetch(
        new Request("https://worker.example.com/api/probe-doorbell", {
          method: "POST",
          headers: { Authorization: "Bearer tok-secret" },
        }),
        vpcEnv,
      );
      assert.equal(resp.status, 200);
      const data = (await resp.json()) as { ok: boolean; mode: string; status: number };
      assert.equal(data.ok, true);
      assert.equal(data.mode, "vpc");
      assert.equal(data.status, 202);
      assert.equal(publicCalled, false);
      assert.equal(vpcCalledUrl, "http://receiver.internal:8787/hook/wake");
      assert.equal(vpcWakeHeader, "vpc-wake-secret");
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("appendEvent() caps _status/events.json at 50 entries", async () => {
    const { bucket, store } = createMockR2();
    for (let i = 0; i < 60; i++) {
      await appendEvent(bucket, { ts: 1000 + i, type: "email_received", id: `m-${i}`, ok: true });
    }
    const raw = store.get(STATUS_OBJECT_KEY);
    assert.ok(raw);
    const status = await loadStatus(bucket);
    assert.equal(status.events.length, MAX_EVENTS);
    assert.equal(status.events[0].id, "m-59");
    assert.equal(status.events[49].id, "m-10");
  });

  it("encodeBase64Wrapped wraps at 76 chars with CRLF", () => {
    const data = crypto.randomBytes(200);
    const wrapped = encodeBase64Wrapped(new Uint8Array(data));
    const lines = wrapped.split("\r\n");
    assert.ok(lines.length > 1);
    for (let i = 0; i < lines.length - 1; i++) {
      assert.equal(lines[i].length, 76);
    }
    assert.deepEqual(Buffer.from(lines.join(""), "base64"), data);
  });

  it("fetch() POST /api/send-test-email validates config, sends localized email, and sanitizes errors", async () => {
    const { bucket } = createMockR2();
    const sent: Array<{ from: string; to: string; subject: string; text: string }> = [];

    const unconfiguredEnv: Env = {
      MAIL_BUCKET: bucket,
      OUTBOUND_MAIL: { async send(m) { sent.push(m); } },
      RSA_PUBLIC_KEY_PEM: pubPem,
      WORKER_API_TOKEN: "tok-secret",
    };
    const r400 = await handleFetch(
      new Request("https://worker.example.com/api/send-test-email", {
        method: "POST",
        headers: { Authorization: "Bearer tok-secret" },
      }),
      unconfiguredEnv,
    );
    assert.equal(r400.status, 400);
    assert.equal(sent.length, 0);

    const okEnv: Env = {
      ...unconfiguredEnv,
      TEST_EMAIL_FROM: "test-from@example.com",
      TEST_EMAIL_TO: "test-to@example.com",
      TIMEZONE: "Asia/Shanghai",
    };
    const r200 = await handleFetch(
      new Request("https://worker.example.com/api/send-test-email", {
        method: "POST",
        headers: { Authorization: "Bearer tok-secret" },
      }),
      okEnv,
    );
    assert.equal(r200.status, 200);
    const okData = (await r200.json()) as { ok: boolean; id: string; formatted_time: string };
    assert.equal(okData.ok, true);
    assert.match(okData.id, /^test-/);
    assert.match(okData.formatted_time, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \(Asia\/Shanghai\)$/);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].from, "test-from@example.com");
    assert.equal(sent[0].to, "test-to@example.com");
    assert.ok(sent[0].subject.includes(okData.formatted_time));
    assert.ok(sent[0].text.includes(okData.formatted_time));
    assert.ok(sent[0].text.includes(okData.id));

    const status = await loadStatus(bucket);
    assert.equal(status.events[0].type, "test_email");
    assert.equal(status.events[0].ok, true);

    const failEnv: Env = {
      ...okEnv,
      OUTBOUND_MAIL: {
        async send() {
          throw new Error("internal smtp stack detail");
        },
      },
    };
    const r502 = await handleFetch(
      new Request("https://worker.example.com/api/send-test-email", {
        method: "POST",
        headers: { Authorization: "Bearer tok-secret" },
      }),
      failEnv,
    );
    assert.equal(r502.status, 502);
    const failText = await r502.text();
    assert.equal(failText.includes("internal smtp stack detail"), false);
  });
});
