import type { Env } from "./types.ts";

export interface WorkerConfig {
  fallbackDelayMinutes: number;
  fallbackMaxBytes: number;
  fallbackBatchLimit: number;
  enableWebUI: boolean;
  timeZone: string;
}

const DEFAULT_FALLBACK_DELAY_MINUTES = 20;
const DEFAULT_FALLBACK_MAX_BYTES = 15 * 1024 * 1024; // 15 MiB
const DEFAULT_FALLBACK_BATCH_LIMIT = 5;
const DEFAULT_TIMEZONE = "Asia/Shanghai";

function parseTimeZone(raw: string | undefined): string {
  const candidate = raw?.trim() || DEFAULT_TIMEZONE;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: candidate });
    return candidate;
  } catch {
    return "UTC";
  }
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return n;
}

export function getWorkerConfig(env: Env): WorkerConfig {
  return {
    fallbackDelayMinutes: parsePositiveInt(env.FALLBACK_DELAY_MINUTES, DEFAULT_FALLBACK_DELAY_MINUTES),
    fallbackMaxBytes: parsePositiveInt(env.FALLBACK_MAX_BYTES, DEFAULT_FALLBACK_MAX_BYTES),
    fallbackBatchLimit: parsePositiveInt(env.FALLBACK_BATCH_LIMIT, DEFAULT_FALLBACK_BATCH_LIMIT),
    enableWebUI: (env.ENABLE_WEB_UI ?? "false").trim().toLowerCase() === "true",
    timeZone: parseTimeZone(env.TIMEZONE),
  };
}
