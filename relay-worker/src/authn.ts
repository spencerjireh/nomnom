// Who is calling: the failed-auth throttle and the two auth checks.
//
// A request to an unknown feed and one with a wrong MAC get the same 401 and
// both count against the caller's address: the feed id is derived from the
// channel password, so each is a guess at it. A wrong relay secret counts the
// same way.

import { verifyHmac } from "./auth";
import { limiterPolicy, type Env } from "./env";
import { parseFeedAuth, verifyFeedMac } from "./feed-auth";
import { errorResponse, feedTag, jsonResponse, log } from "./http";
import type { LimiterVerdict } from "./limiter";

// Per-isolate caches. Both are optimisations only; correctness never depends
// on a hit, and an isolate restart just empties them.
//
// AUTH_KEYS: feed id -> auth key, so a request does not pay an extra RPC to
// the feed's object just to learn the key. Misses are not cached. A deleted
// feed can linger here for up to the TTL in other isolates; its object
// answers 404 by then, so such a request finds nothing.
//
// PROVEN: client|feed pairs that authenticated recently, so the steady state
// (one device talking to its own channel) skips the limiter entirely.
const AUTH_KEY_TTL_MS = 60_000;
const PROVEN_TTL_MS = 600_000;
const CACHE_MAX = 1024;
const AUTH_KEYS = new Map<string, { key: string; exp: number }>();
const PROVEN = new Map<string, number>();

function cachePut<V>(map: Map<string, V>, k: string, v: V): void {
  if (map.size >= CACHE_MAX) map.clear();
  map.set(k, v);
}

export function forgetFeed(feedId: string): void {
  AUTH_KEYS.delete(feedId);
}

async function feedAuthKey(env: Env, feedId: string): Promise<string | null> {
  const now = Date.now();
  const hit = AUTH_KEYS.get(feedId);
  if (hit !== undefined && hit.exp > now) return hit.key;
  const key = await env.FEED.get(env.FEED.idFromName(feedId)).authKey();
  if (key !== null) cachePut(AUTH_KEYS, feedId, { key, exp: now + AUTH_KEY_TTL_MS });
  return key;
}

// The first 64 bits of an IPv6 address as four zero-padded groups, or null if
// `ip` does not parse. Handles `::` compression and a trailing IPv4 part.
export function ipv6Prefix64(ip: string): string | null {
  let text = ip;
  const v4 = text.match(/^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const [a, b, c, d] = v4.slice(2).map(Number);
    text = `${v4[1]}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] === "" ? [] : halves[0].split(":");
  const tail = halves.length === 2 && halves[1] !== "" ? halves[1].split(":") : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...tail];
  if (!groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  return groups
    .slice(0, 4)
    .map((g) => g.toLowerCase().padStart(4, "0"))
    .join(":");
}

// The address failures are counted against. IPv6 is cut to its /64 (one
// subscriber, typically). The header is absent only off Cloudflare's edge
// (local dev), where everyone shares one bucket.
export function clientKey(req: Request): string {
  const ip = req.headers.get("CF-Connecting-IP") ?? "";
  if (ip === "") return "local";
  if (!ip.includes(":")) return ip;
  return ipv6Prefix64(ip) ?? ip;
}

function blockedResponse(verdict: LimiterVerdict): Response {
  // The wait is in the body as well as the header: a browser cannot read
  // Retry-After across origins unless it is exposed, and a body always works.
  const res = jsonResponse({ error: "rate-limited", retry_after: verdict.retryAfter }, 429);
  res.headers.set("Retry-After", String(verdict.retryAfter));
  return res;
}

// Count one failed attempt from this address; returns the 429 if that blocks it.
export async function countFailure(env: Env, req: Request, what: string): Promise<Response | null> {
  const client = clientKey(req);
  const limiter = env.AUTH_LIMITER.get(env.AUTH_LIMITER.idFromName(client));
  const verdict = await limiter.fail(limiterPolicy(env));
  if (!verdict.blocked) {
    log("auth-fail", { what });
    return null;
  }
  log("auth-blocked", { what, retry_after: verdict.retryAfter });
  return blockedResponse(verdict);
}

async function blockedNow(env: Env, req: Request): Promise<Response | null> {
  const limiter = env.AUTH_LIMITER.get(env.AUTH_LIMITER.idFromName(clientKey(req)));
  const verdict = await limiter.check();
  return verdict.blocked ? blockedResponse(verdict) : null;
}

// Authenticate a /feeds/:id/* request. Returns null to proceed, or the
// Response to send instead.
export async function authFeed(
  req: Request,
  env: Env,
  url: URL,
  feedId: string,
  allowQueryAuth: boolean,
): Promise<Response | null> {
  const envelope = parseFeedAuth(req, url, allowQueryAuth);
  if (!envelope.ok) return errorResponse(envelope.reason, envelope.status);

  const proven = `${clientKey(req)}|${feedId}`;
  const now = Date.now();
  const isProven = (PROVEN.get(proven) ?? 0) > now;
  // A blocked address is turned away before any other work, and before it can
  // learn whether this guess was right.
  if (!isProven) {
    const blocked = await blockedNow(env, req);
    if (blocked !== null) return blocked;
  }
  if (await verifyFeedMac(req, url, envelope, await feedAuthKey(env, feedId))) {
    if (!isProven) cachePut(PROVEN, proven, now + PROVEN_TTL_MS);
    return null;
  }
  PROVEN.delete(proven);
  return (await countFailure(env, req, `feed ${feedTag(feedId)}`)) ?? errorResponse("unauthorized", 401);
}

// Authenticate a request signed with the relay secret.
export async function authRelay(req: Request, env: Env, url: URL): Promise<Response | null> {
  const blocked = await blockedNow(env, req);
  if (blocked !== null) return blocked;
  const auth = await verifyHmac(req, url, env.NOMNOM_HMAC_SECRET);
  if (auth.ok) return null;
  if (auth.reason !== "bad-mac") return errorResponse(auth.reason, auth.status);
  return (await countFailure(env, req, "relay secret")) ?? errorResponse(auth.reason, auth.status);
}
