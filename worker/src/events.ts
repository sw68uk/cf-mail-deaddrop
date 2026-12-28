import type { DoorbellResult, R2BucketLike, RelayEvent, StatusDocument } from "./types.ts";

export const STATUS_OBJECT_KEY = "_status/events.json";
export const MAX_EVENTS = 50;

export async function loadStatus(bucket: R2BucketLike): Promise<StatusDocument> {
  try {
    const obj = await bucket.get(STATUS_OBJECT_KEY);
    if (!obj) {
      return { events: [] };
    }
    const parsed = JSON.parse(await obj.text()) as Partial<StatusDocument>;
    const events = Array.isArray(parsed?.events) ? (parsed.events as RelayEvent[]) : [];
    const last_doorbell =
      parsed?.last_doorbell && typeof parsed.last_doorbell === "object"
        ? (parsed.last_doorbell as DoorbellResult)
        : undefined;
    return {
      events: events.slice(0, MAX_EVENTS),
      last_doorbell,
    };
  } catch {
    return { events: [] };
  }
}

export async function appendEvent(
  bucket: R2BucketLike,
  event: RelayEvent,
  doorbellUpdate?: DoorbellResult,
): Promise<StatusDocument> {
  const doc = await loadStatus(bucket);
  const next: StatusDocument = {
    events: [event, ...doc.events].slice(0, MAX_EVENTS),
    last_doorbell: doorbellUpdate ?? doc.last_doorbell,
  };
  await bucket.put(STATUS_OBJECT_KEY, JSON.stringify(next), {
    httpMetadata: { contentType: "application/json" },
  });
  return next;
}
