// Test helpers: signed-request builders for the relay's two auth schemes.
// All crypto + encoding primitives come from `../src/` so the tests can't drift
// out of sync with the production code they're checking.

import {
  BODY_HASH_HEADER,
  bytesToHex,
  hexToBytes,
  hmacSha256Hex,
  sha256Hex,
  signedMessage,
} from "../src/crypto-util";
import type { Feed } from "../src/feed";
import type { AuthLimiter } from "../src/limiter";
import { env, SELF } from "cloudflare:test";

declare global {
  namespace Cloudflare {
    interface Env {
      BUCKET: R2Bucket;
      FEED: DurableObjectNamespace<Feed>;
      AUTH_LIMITER: DurableObjectNamespace<AuthLimiter>;
    }
  }
}

const HMAC_PREFIX = "NMNM-HMAC-SHA256";
const FEED_KEY_PREFIX = "NMNM-FEEDKEY-SHA256";

export const TEST_SECRET = "test-secret-do-not-use-in-prod";
export const BASE = "https://relay.test";

// Auth keys of the feeds this test run minted, by feed id. A feed that was
// never minted signs with a throwaway key, which is exactly what a client
// guessing at an id would have.
const AUTH_KEYS = new Map<string, string>();

export function randomHex(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function authKeyFor(feedId: string): Uint8Array {
  return hexToBytes(AUTH_KEYS.get(feedId) ?? randomHex(32));
}

// A feed id of the shape clients derive: 16 bytes, base64url, 22 chars.
export function randomFeedId(): string {
  return randomBase64(16);
}

type Body = string | Uint8Array;

export interface SignOpts {
  body?: Body;
  // Send this Content-Length instead of the body's real length.
  contentLength?: number;
  tsOverride?: number;
  // Leave out, or lie about, the body hash header.
  bodyHash?: string | null;
  ip?: string;
}

// Build a request signed the way the clients sign: the MAC covers the method,
// path, query, timestamp and the SHA-256 of the body.
async function signed(
  scheme: string,
  key: Uint8Array | string,
  method: string,
  path: string,
  opts: SignOpts,
): Promise<Request> {
  const url = new URL(`${BASE}${path}`);
  const ts = opts.tsOverride ?? Math.floor(Date.now() / 1000);
  const hash = opts.body === undefined ? "" : await sha256Hex(opts.body);
  const mac = await hmacSha256Hex(key, signedMessage(method, url, String(ts), hash));
  const headers: Record<string, string> = { Authorization: `${scheme} ${ts}:${mac}` };
  const declared = opts.bodyHash === undefined ? hash : opts.bodyHash;
  if (declared) headers[BODY_HASH_HEADER] = declared;
  if (opts.ip !== undefined) headers["CF-Connecting-IP"] = opts.ip;
  if (opts.body !== undefined) {
    const len = typeof opts.body === "string" ? new TextEncoder().encode(opts.body).byteLength : opts.body.byteLength;
    headers["Content-Length"] = String(opts.contentLength ?? len);
  }
  return new Request(url, { method, headers, body: opts.body });
}

export function signedHmacRequest(
  method: string,
  path: string,
  opts: SignOpts & { secret?: string } = {},
): Promise<Request> {
  return signed(HMAC_PREFIX, opts.secret ?? TEST_SECRET, method, path, opts);
}

export function signedFeedRequest(
  method: string,
  path: string,
  feedId: string,
  opts: SignOpts = {},
): Promise<Request> {
  return signed(FEED_KEY_PREFIX, authKeyFor(feedId), method, path, opts);
}

export async function feedWsUrl(
  feedId: string,
  sinceSeq = 0,
  opts: { tsOverride?: number; macOverride?: string } = {},
): Promise<string> {
  const url = new URL(`${BASE}/feeds/${feedId}/ws?since=${sinceSeq}`);
  const ts = opts.tsOverride ?? Math.floor(Date.now() / 1000);
  const mac =
    opts.macOverride ??
    (await hmacSha256Hex(authKeyFor(feedId), signedMessage("GET", url, String(ts), "")));
  return `${url.toString()}&auth=${ts}:${mac}`;
}

export interface WsFrame {
  type: string;
  seq?: number;
  post_id?: string;
  created_at?: number;
  size?: number;
  rev?: number;
  pinned?: number;
  deleted?: number;
  action?: string;
  member?: { member_id: string; name: string };
  cursor?: number;
}

export interface OpenWs {
  status: number;
  ws: WebSocket | null;
  frames: WsFrame[];
  // Resolve once at least `n` frames have arrived, or after `budgetMs`.
  next(n: number, budgetMs?: number): Promise<WsFrame[]>;
  close(): void;
}

// Open a /ws socket through the Worker. Tests must call `close()` in `finally`
// so isolated-storage teardown finds the DO idle.
export async function openFeedWs(url: string): Promise<OpenWs> {
  const res = await SELF.fetch(url, { headers: { Upgrade: "websocket" } });
  const frames: WsFrame[] = [];
  const waiters: { n: number; resolve: () => void }[] = [];
  const ws = res.webSocket ?? null;
  if (ws) {
    ws.accept();
    ws.addEventListener("message", (ev) => {
      if (typeof ev.data !== "string") return;
      try {
        frames.push(JSON.parse(ev.data) as WsFrame);
      } catch {
        return;
      }
      for (const w of [...waiters]) {
        if (frames.length >= w.n) {
          waiters.splice(waiters.indexOf(w), 1);
          w.resolve();
        }
      }
    });
  }
  return {
    status: res.status,
    ws,
    frames,
    next(n, budgetMs = 3000) {
      if (frames.length >= n) return Promise.resolve(frames.slice());
      return new Promise<WsFrame[]>((resolve) => {
        const w = { n, resolve: () => { clearTimeout(t); resolve(frames.slice()); } };
        const t = setTimeout(() => {
          const i = waiters.indexOf(w);
          if (i >= 0) waiters.splice(i, 1);
          resolve(frames.slice());
        }, budgetMs);
        waiters.push(w);
      });
    },
    close() {
      try {
        ws?.close(1000, "test-done");
      } catch {
        // already closed
      }
    },
  };
}

export async function putPost(
  feedId: string,
  postId: string,
  body = "p",
): Promise<Response> {
  const bytes = new TextEncoder().encode(body);
  return SELF.fetch(
    await signedFeedRequest("PUT", `/feeds/${feedId}/posts/${postId}`, feedId, {
      body: bytes}),
  );
}

export function feedStub(feedId: string): DurableObjectStub<Feed> {
  return env.FEED.get(env.FEED.idFromName(feedId));
}

export function randomMemberId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export function randomBase64(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export interface MintedFeed {
  feed_id: string;
  created_at: number;
  member_id: string;
  auth_key: string;
}

export async function mintFeed(
  fetcher: Fetcher,
  opts: { name?: string; identityPubkey?: string } = {},
): Promise<MintedFeed> {
  const memberId = randomMemberId();
  const feedId = randomFeedId();
  const authKey = randomHex(32);
  const body = JSON.stringify({
    feed_id: feedId,
    auth_key: authKey,
    member_card: {
      member_id: memberId,
      identity_pubkey: opts.identityPubkey ?? randomBase64(32),
      name: opts.name ?? "test-device",
    },
  });
  const req = await signedHmacRequest("POST", "/feeds", { body });
  const res = await fetcher.fetch(req);
  if (res.status !== 201) {
    throw new Error(`mint failed: ${res.status} ${await res.text()}`);
  }
  const parsed = (await res.json()) as { feed_id: string; created_at: number };
  AUTH_KEYS.set(parsed.feed_id, authKey);
  return { ...parsed, member_id: memberId, auth_key: authKey };
}
