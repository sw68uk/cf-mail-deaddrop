import type { Env } from "./types.ts";

const textEncoder = new TextEncoder();

async function sha256Bytes(value: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(value));
  return new Uint8Array(digest);
}

/**
 * Constant-time equality comparison via SHA-256 hashing + XOR accumulation.
 */
export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  let diff = 0;
  for (let i = 0; i < ha.length; i++) {
    diff |= ha[i] ^ hb[i];
  }
  return diff === 0;
}

function extractBearerToken(header: string | null): string | null {
  if (!header) return null;
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : null;
}

function extractBasicPassword(header: string | null): string | null {
  if (!header) return null;
  const match = header.match(/^Basic\s+(.+)$/i);
  if (!match) return null;
  try {
    const decoded = atob(match[1].trim());
    const sep = decoded.indexOf(":");
    if (sep === -1) return null;
    return decoded.slice(sep + 1);
  } catch {
    return null;
  }
}

export type AuthOutcome =
  | { ok: true }
  | { ok: false; response: Response };

/**
 * Fail-closed request authorization.
 * - Missing WORKER_API_TOKEN => 503 Service Unavailable.
 * - API routes accept Authorization: Bearer <token>.
 * - Page routes accept Authorization: Bearer <token> or Basic Auth (password = token).
 */
export async function authorizeRequest(
  request: Request,
  env: Env,
  allowBasic: boolean,
): Promise<AuthOutcome> {
  const expected = env.WORKER_API_TOKEN?.trim();
  if (!expected) {
    return {
      ok: false,
      response: new Response(JSON.stringify({ error: "WORKER_API_TOKEN not configured" }), {
        status: 503,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      }),
    };
  }

  const authHeader = request.headers.get("Authorization");
  const bearer = extractBearerToken(authHeader);
  if (bearer && (await constantTimeEqual(bearer, expected))) {
    return { ok: true };
  }

  if (allowBasic) {
    const basicPass = extractBasicPassword(authHeader);
    if (basicPass && (await constantTimeEqual(basicPass, expected))) {
      return { ok: true };
    }
  }

  return {
    ok: false,
    response: new Response(JSON.stringify({ error: "unauthorized" }), {
      status: 401,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        ...(allowBasic ? { "WWW-Authenticate": 'Basic realm="cf-mail-deaddrop-worker"' } : {}),
      },
    }),
  };
}
