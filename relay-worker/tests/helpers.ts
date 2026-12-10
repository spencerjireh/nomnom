// Test helpers: signed-request builders for the relay's two auth schemes.
// All crypto + encoding primitives come from `../src/` so the tests can't drift
// out of sync with the production code they're checking.

import {
  bytesToHex,
  hexToBytes,
  hmacSha256Hex,
  urlsafeBase64Encode,
} from "../src/crypto-util";
import type { Feed } from "../src/feed";
import type { AuthLimiter } from "../src/limiter";
import { env, SELF } from "cloudflare:test";

declare module "cloudflare:test" {
  interface ProvidedEnv {
    BUCKET: R2Bucket;
    FEED: DurableObjectNamespace<Feed>;
    AUTH_LIMITER: DurableObjectNamespace<AuthLimiter>;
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

function pathOnly(p: string): string {
  const q = p.indexOf("?");
  return q < 0 ? p : p.slice(0, q);
}

export async function signedHmacRequest(
  method: string,
  path: string,
  opts: {
    body?: BodyInit;
    contentLength?: number;
    tsOverride?: number;
    secret?: string;
  } = {},
): Promise<Request> {
  const ts = opts.tsOverride ?? Math.floor(Date.now() / 1000);
  const msg = `${method}\n${pathOnly(path)}\n${ts}`;
  const mac = await hmacSha256Hex(opts.secret ?? TEST_SECRET, msg);
  const headers: Record<string, string> = {
    Authorization: `${HMAC_PREFIX} ${ts}:${mac}`,
  };
  if (opts.contentLength !== undefined) {
    headers["Content-Length"] = String(opts.contentLength);
  }
  return new Request(`${BASE}${path}`, {
    method,
    headers,
    body: opts.body,
  });
}

export async function signedFeedRequest(
  method: string,
  path: string,
  feedId: string,
  opts: { body?: BodyInit; contentLength?: number; ip?: string } = {},
): Promise<Request> {
  const ts = Math.floor(Date.now() / 1000);
  const msg = `${method}\n${pathOnly(path)}\n${ts}`;
  const mac = await hmacSha256Hex(authKeyFor(feedId), msg);
  const headers: Record<string, string> = {
    Authorization: `${FEED_KEY_PREFIX} ${ts}:${mac}`,
  };
  if (opts.ip !== undefined) headers["CF-Connecting-IP"] = opts.ip;
  if (opts.contentLength !== undefined) {
    headers["Content-Length"] = String(opts.contentLength);
  }
  return new Request(`${BASE}${path}`, {
    method,
    headers,
    body: opts.body,
  });
}

// Build a /ws URL carrying the feed-key MAC in the `?auth=` query param (the
// shape a browser WebSocket must use, since it can't set headers). `tsOverride`
// lets a test forge an out-of-window timestamp to exercise the clock-skew gate.
export async function feedWsUrl(
  feedId: string,
  sinceSeq = 0,
  opts: { tsOverride?: number; macOverride?: string } = {},
): Promise<string> {
  const path = `/feeds/${feedId}/ws`;
  const ts = opts.tsOverride ?? Math.floor(Date.now() / 1000);
  const mac =
    opts.macOverride ??
    (await hmacSha256Hex(authKeyFor(feedId), `GET\n${path}\n${ts}`));
  return `${BASE}${path}?since=${sinceSeq}&auth=${ts}:${mac}`;
}

export interface WsFrame {
  type: string;
  seq?: number;
  slot_id?: string;
  created_at?: number;
  size?: number;
  rev?: number;
  pinned?: number;
  deleted?: number;
  action?: string;
  member?: { member_id: string; name: string };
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

export async function putSlot(
  feedId: string,
  slotId: string,
  body = "p",
): Promise<Response> {
  const bytes = new TextEncoder().encode(body);
  return SELF.fetch(
    await signedFeedRequest("PUT", `/feeds/${feedId}/slots/${slotId}`, feedId, {
      body: bytes,
      contentLength: bytes.byteLength,
    }),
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
  return urlsafeBase64Encode(bytes);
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
