export interface R2ObjectMeta {
  key: string;
  size: number;
  uploaded: Date;
  customMetadata?: Record<string, string>;
}

export interface R2ObjectBody extends R2ObjectMeta {
  arrayBuffer(): Promise<ArrayBuffer>;
  text(): Promise<string>;
}

export interface R2ListResult {
  objects: R2ObjectMeta[];
  truncated: boolean;
  cursor?: string;
}

export interface R2BucketLike {
  get(key: string): Promise<R2ObjectBody | null>;
  put(
    key: string,
    value: ArrayBuffer | ArrayBufferView | string | ReadableStream | Blob | null,
    options?: {
      customMetadata?: Record<string, string>;
      httpMetadata?: { contentType?: string };
    },
  ): Promise<R2ObjectMeta | null>;
  delete(keys: string | string[]): Promise<void>;
  list(options?: {
    prefix?: string;
    limit?: number;
    cursor?: string;
  }): Promise<R2ListResult>;
}

export interface SendEmailAttachmentLike {
  content: string | ArrayBuffer | ArrayBufferView;
  filename: string;
  type: string;
  disposition: "attachment" | "inline";
}

export interface SendEmailBindingLike {
  send(message: {
    from: string;
    to: string;
    subject: string;
    text: string;
    html?: string;
    attachments?: SendEmailAttachmentLike[];
  }): Promise<unknown>;
}

export interface EmailMessageLike {
  readonly from: string;
  readonly to: string;
  readonly raw: ReadableStream<Uint8Array>;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

export interface FetcherLike {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export type DoorbellMode = "public" | "vpc";

export interface Env {
  MAIL_BUCKET: R2BucketLike;
  OUTBOUND_MAIL: SendEmailBindingLike;
  RSA_PUBLIC_KEY_PEM: string;
  WORKER_API_TOKEN?: string;
  DOORBELL_URL?: string;
  DOORBELL_VPC?: FetcherLike;
  WAKE_SECRET?: string;
  CF_ACCESS_CLIENT_ID?: string;
  CF_ACCESS_CLIENT_SECRET?: string;
  RELAY_FROM?: string;
  FALLBACK_EMAIL?: string;
  FALLBACK_DELAY_MINUTES?: string;
  FALLBACK_MAX_BYTES?: string;
  FALLBACK_BATCH_LIMIT?: string;
  ENABLE_WEB_UI?: string;
  TEST_EMAIL_FROM?: string;
  TEST_EMAIL_TO?: string;
  TIMEZONE?: string;
}

export type EventType = "email_received" | "doorbell" | "fallback_relayed" | "fallback_alert" | "test_email" | "error";

export interface RelayEvent {
  ts: number;
  type: EventType;
  id?: string;
  size?: number;
  ok: boolean;
  status?: number;
  latency_ms?: number;
  detail?: string;
}

export interface DoorbellResult {
  ts: number;
  mode: DoorbellMode;
  ok: boolean;
  status?: number;
  latency_ms: number;
  error?: string;
}

export interface StatusDocument {
  events: RelayEvent[];
  last_doorbell?: DoorbellResult;
}
