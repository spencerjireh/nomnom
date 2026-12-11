// Small HTTP helpers shared by the Worker and the Feed object.

import { declaredBodyHash, sha256Hex } from "./crypto-util";

// Longest a long-poll may park. Cloudflare allows a client-attached request to
// run much longer; 30 s keeps well inside every proxy's idle timeout.
export const MAX_BUDGET_MS = 30_000;
// Largest upload (a sealed post body or attachment). Cloudflare's edge caps
// request bodies at 100 MB on the Free and Pro plans, so nothing bigger could
// arrive anyway; the clients enforce the same number before uploading.
export const MAX_BODY_BYTES = 100 * 1024 * 1024;
// Largest JSON body (create a feed, publish a member card).
export const MAX_JSON_BYTES = 64 * 1024;

export function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

// Every error the relay returns is `{ "error": "<kebab-case-reason>" }`.
export function errorResponse(reason: string, status: number): Response {
  return jsonResponse({ error: reason }, status);
}

// One structured line per event worth finding later (faults, lockouts).
// Never log keys, MACs or bodies; feed ids are cut to a prefix.
export function log(event: string, fields: Record<string, unknown> = {}): void {
  console.log(JSON.stringify({ event, ...fields }));
}

export function feedTag(feedId: string): string {
  return feedId.slice(0, 6);
}

export function errorText(e: unknown): string {
  return e instanceof Error ? `${e.name}: ${e.message}` : String(e);
}

// Refuse a body before reading it: Content-Length must be present and within
// `maxBytes`. Returns null when the body may be read.
export function rejectBody(req: Request, maxBytes: number): Response | null {
  const raw = req.headers.get("Content-Length") ?? "";
  const len = /^[0-9]+$/.test(raw) ? Number.parseInt(raw, 10) : Number.NaN;
  if (!Number.isFinite(len)) return errorResponse("length-required", 411);
  if (len > maxBytes) return errorResponse("payload-too-large", 413);
  if (req.body === null) return errorResponse("empty-body", 400);
  return null;
}

// Read a small JSON body and check it against the hash the request signed.
export async function readSignedJson(req: Request): Promise<{ value: unknown } | Response> {
  const refused = rejectBody(req, MAX_JSON_BYTES);
  if (refused !== null) return refused;
  const declared = declaredBodyHash(req);
  if (declared === null || declared === "") return errorResponse("missing-body-hash", 400);
  const bytes = new Uint8Array(await req.arrayBuffer());
  if (bytes.byteLength > MAX_JSON_BYTES) return errorResponse("payload-too-large", 413);
  if ((await sha256Hex(bytes)) !== declared) return errorResponse("body-hash-mismatch", 400);
  try {
    return { value: JSON.parse(new TextDecoder().decode(bytes)) as unknown };
  } catch {
    return errorResponse("bad-json", 400);
  }
}

// A non-negative integer query parameter; anything else reads as `fallback`.
export function parseCount(s: string | null, fallback = 0): number {
  if (s === null || !/^[0-9]{1,15}$/.test(s)) return fallback;
  return Number.parseInt(s, 10);
}
