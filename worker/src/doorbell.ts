import type { DoorbellMode, DoorbellResult, Env } from "./types.ts";

const DOORBELL_TIMEOUT_MS = 3000;

/**
 * Send an empty-body POST webhook to DOORBELL_URL with a 3-second timeout.
 * Routing is automatically inferred from the DOORBELL_VPC binding:
 *   - bound:   uses Cloudflare Workers VPC Service binding env.DOORBELL_VPC.fetch().
 *   - unbound: uses standard globalThis.fetch() over the public internet.
 *
 * Never throws: all failures are captured and returned as structured metadata.
 */
export async function ringDoorbell(
  env: Env,
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<DoorbellResult> {
  const mode: DoorbellMode = env.DOORBELL_VPC ? "vpc" : "public";
  const url = env.DOORBELL_URL?.trim();
  const started = Date.now();
  if (!url) {
    return {
      ts: started,
      mode,
      ok: false,
      latency_ms: 0,
      error: "DOORBELL_URL not configured",
    };
  }

  const doFetch: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response> = env.DOORBELL_VPC
    ? (input, init) => env.DOORBELL_VPC!.fetch(input, init)
    : fetchImpl;

  const headers = new Headers();
  if (env.WAKE_SECRET) {
    headers.set("X-Wake-Secret", env.WAKE_SECRET);
  }
  if (env.CF_ACCESS_CLIENT_ID) {
    headers.set("CF-Access-Client-Id", env.CF_ACCESS_CLIENT_ID);
  }
  if (env.CF_ACCESS_CLIENT_SECRET) {
    headers.set("CF-Access-Client-Secret", env.CF_ACCESS_CLIENT_SECRET);
  }

  try {
    const resp = await doFetch(url, {
      method: "POST",
      headers,
      signal: AbortSignal.timeout(DOORBELL_TIMEOUT_MS),
    });
    const latency_ms = Date.now() - started;
    const ok = resp.status >= 200 && resp.status < 300;
    return {
      ts: started,
      mode,
      ok,
      status: resp.status,
      latency_ms,
      error: ok ? undefined : `unexpected HTTP ${resp.status}`,
    };
  } catch (err) {
    return {
      ts: started,
      mode,
      ok: false,
      latency_ms: Date.now() - started,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
