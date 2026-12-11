// HTTP + WebSocket client for the relay Worker's /feeds/* endpoints. Status
// semantics mirror nomnom.py's _relay_mint_feed / _relay_* feed helpers.
//
// Two auth schemes:
//   - mintFeed (POST /feeds) is gated by the deployment-wide relay HMAC secret —
//     only your relay's users can create feeds.
//   - every /feeds/:id/* request is signed with the channel's auth key, which
//     comes from the channel password (crypto/channel) and which the relay
//     stored when the channel was created. A feed the relay does not know and
//     a wrong key get the same 401 `unauthorized`; the relay counts those per
//     network address and answers 429 once there are too many.
//
// The query string is appended to the fetched URL but stripped before signing
// (the Worker signs over the bare pathname).

import { feedAuthEnvelope, feedHeaders } from "../crypto/feed-auth";
import { relayHeaders } from "../crypto/relay-auth";
import {
  RELAY_THROTTLED_WAIT_MS,
  WS_PING_INTERVAL_MS,
  WS_RECONNECT_MAX_MS,
  WS_RECONNECT_MIN_MS,
} from "../config";
import { sleep } from "../util/sleep";
import type { Member, RelayConfig } from "../types";
import { RelayError, isAuthFailure, isThrottled, relayError } from "./errors";

export interface MintResult {
  feed_id: string;
  created_at: number;
}

export interface FeedMeta {
  created_at: number;
  last_used_at: number;
  /** Bytes the channel holds on the relay (posts + attachments). */
  used: number;
  /** The relay's per-channel cap, in bytes. */
  quota: number;
}

/**
 * One post's row in the relay's index. The relay keeps one row per post and
 * rewrites it in place: `seq` is the feed-wide change counter's value when the
 * row last changed (created, edited, pinned, unpinned or deleted), so "rows
 * with seq > cursor" is everything a device has not seen yet. A deleted post
 * stays as a tombstone row (`deleted: 1`, no body).
 */
export interface PostRow {
  seq: number;
  post_id: string;
  created_at: number;
  size: number;
  rev: number;
  pinned: number;
  deleted: number;
}

/** A frame pushed over the /ws socket: a post row that changed, or a device
 * joining/leaving. */
export type FeedFrame =
  | ({ type: "post" } & PostRow)
  | { type: "member"; action: "join" | "leave"; member: Member };

function postRow(f: Record<string, unknown>): PostRow | null {
  const { seq, post_id, created_at } = f;
  if (typeof seq !== "number" || typeof post_id !== "string" || typeof created_at !== "number") {
    return null;
  }
  const num = (v: unknown, dflt: number) => (typeof v === "number" ? v : dflt);
  return {
    seq,
    post_id,
    created_at,
    size: num(f.size, 0),
    rev: num(f.rev, 1),
    pinned: num(f.pinned, 0),
    deleted: num(f.deleted, 0),
  };
}

/**
 * Parse a raw socket message into a FeedFrame, or null for anything that is
 * not one: the "pong" keepalive reply, non-JSON, or an unknown/malformed type.
 */
export function parseFrame(data: unknown): FeedFrame | null {
  if (typeof data !== "string") return null;
  let obj: unknown;
  try {
    obj = JSON.parse(data);
  } catch {
    return null;
  }
  if (typeof obj !== "object" || obj === null) return null;
  const f = obj as Record<string, unknown>;
  switch (f.type) {
    case "post": {
      const row = postRow(f);
      return row ? { type: "post", ...row } : null;
    }
    case "member": {
      const m = f.member as Record<string, unknown> | undefined;
      if (
        (f.action === "join" || f.action === "leave") &&
        m &&
        typeof m.member_id === "string" &&
        typeof m.identity_pubkey === "string" &&
        typeof m.name === "string"
      ) {
        const member: Member = {
          member_id: m.member_id,
          identity_pubkey: m.identity_pubkey,
          name: m.name,
        };
        if (typeof m.joined_at === "number") member.joined_at = m.joined_at;
        return { type: "member", action: f.action, member };
      }
      return null;
    }
    default:
      return null;
  }
}

/** Where the live connection stands, for the status shown to the user. */
export type LinkState = "connecting" | "live" | "reconnecting" | "throttled";

/** How long to stay quiet after a 429: what the relay asked for, else a minute. */
export function throttleWaitMs(e: unknown): number {
  const asked = e instanceof RelayError ? e.retryAfter : undefined;
  return asked ? asked * 1000 : RELAY_THROTTLED_WAIT_MS;
}

function stripTrailingSlash(u: string): string {
  return u.replace(/\/+$/, "");
}

/**
 * Mint a feed. HMAC-gated by the relay secret. The caller names the feed and
 * registers the key its requests will be signed with (both derived from the
 * channel password). 409 `feed-exists` if the id is taken.
 */
export async function mintFeed(
  relay: RelayConfig,
  feedId: string,
  authKeyHex: string,
  memberCard: Member,
  signal?: AbortSignal,
): Promise<MintResult> {
  const path = "/feeds";
  const body = JSON.stringify({ feed_id: feedId, auth_key: authKeyHex, member_card: memberCard });
  const res = await fetch(stripTrailingSlash(relay.url) + path, {
    method: "POST",
    headers: { ...(await relayHeaders(relay.secret, "POST", path, body)), "Content-Type": "application/json" },
    body,
    signal,
  });
  if (res.status === 201) return (await res.json()) as MintResult;
  throw await relayError(res, "mint-failed");
}

/** Auth-key-signed client for a single relay host. */
export class FeedClient {
  constructor(private readonly host: string) {}

  private url(path: string): string {
    return stripTrailingSlash(this.host) + path;
  }

  private wsUrl(path: string): string {
    return this.url(path).replace(/^http(s?):/, "ws$1:");
  }

  private async send(
    authKey: Uint8Array,
    method: string,
    path: string,
    opts: { body?: Uint8Array | string; contentType?: string; signal?: AbortSignal } = {},
  ): Promise<Response> {
    const headers = await feedHeaders(authKey, method, path, opts.body);
    if (opts.body !== undefined) headers["Content-Type"] = opts.contentType ?? "application/octet-stream";
    return fetch(this.url(path), { method, headers, body: opts.body as BodyInit, signal: opts.signal });
  }

  /** PUT with upload progress. `fetch` cannot report how much of a body has
   * been sent, so this one request goes through XMLHttpRequest. Failures look
   * the same as fetch's: a TypeError for the network, AbortError for a cancel. */
  private async upload(
    authKey: Uint8Array,
    path: string,
    body: Uint8Array,
    onProgress: (fraction: number) => void,
    signal?: AbortSignal,
  ): Promise<Response> {
    const headers = await feedHeaders(authKey, "PUT", path, body);
    headers["Content-Type"] = "application/octet-stream";
    return new Promise<Response>((resolve, reject) => {
      const canceled = () => new DOMException("The upload was canceled.", "AbortError");
      if (signal?.aborted) return reject(canceled());
      const xhr = new XMLHttpRequest();
      xhr.open("PUT", this.url(path));
      for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v);
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && ev.total > 0) onProgress(ev.loaded / ev.total);
      };
      const stop = () => xhr.abort();
      signal?.addEventListener("abort", stop, { once: true });
      const settle = (fn: () => void) => {
        signal?.removeEventListener("abort", stop);
        fn();
      };
      xhr.onload = () =>
        settle(() => {
          const empty = xhr.status === 204 || xhr.status === 205 || xhr.status === 304;
          resolve(new Response(empty ? null : xhr.responseText, { status: xhr.status }));
        });
      xhr.onerror = () => settle(() => reject(new TypeError("Failed to reach the relay")));
      xhr.onabort = () => settle(() => reject(canceled()));
      xhr.send(body as XMLHttpRequestBodyInit);
    });
  }

  async getMeta(feedId: string, authKey: Uint8Array, signal?: AbortSignal): Promise<FeedMeta> {
    const res = await this.send(authKey, "GET", `/feeds/${feedId}/meta`, { signal });
    if (res.status === 200) return (await res.json()) as FeedMeta;
    throw await relayError(res, "meta-failed");
  }

  async putMember(
    feedId: string,
    authKey: Uint8Array,
    memberId: string,
    card: Member,
    signal?: AbortSignal,
  ): Promise<void> {
    const res = await this.send(authKey, "PUT", `/feeds/${feedId}/members/${memberId}`, {
      body: JSON.stringify(card),
      contentType: "application/json",
      signal,
    });
    if (res.status === 204) return;
    throw await relayError(res, "put-member-failed");
  }

  /** Take a device off the roster. Leaving is best-effort and never throws
   * (mirrors _relay_delete_member); pass `strict` when the caller needs to
   * know it happened, as removing another device does. */
  async deleteMember(
    feedId: string,
    authKey: Uint8Array,
    memberId: string,
    signal?: AbortSignal,
    strict = false,
  ): Promise<void> {
    try {
      const res = await this.send(authKey, "DELETE", `/feeds/${feedId}/members/${memberId}`, { signal });
      if (strict && res.status !== 204 && res.status !== 404) {
        throw await relayError(res, "delete-member-failed");
      }
    } catch (e) {
      if (strict) throw e;
    }
  }

  async listMembers(
    feedId: string,
    authKey: Uint8Array,
    opts: { signal?: AbortSignal } = {},
  ): Promise<Member[]> {
    const res = await this.send(authKey, "GET", `/feeds/${feedId}/members`, { signal: opts.signal });
    if (res.status === 200) {
      const parsed = (await res.json()) as { members?: Member[] };
      return parsed.members ?? [];
    }
    throw await relayError(res, "list-members-failed");
  }

  /** Revision 1 lives at the bare post path; later ones under /rev/<n>. */
  private postPath(feedId: string, postId: string, rev = 1): string {
    const base = `/feeds/${feedId}/posts/${postId}`;
    return rev > 1 ? `${base}/rev/${rev}` : base;
  }

  /**
   * Publish a sealed post. `rev` 1 creates it (409 `post-exists` if the id
   * was ever used); a higher `rev` replaces the post's body with an edit, and
   * must be exactly one more than the relay's current revision (409
   * `rev-conflict` if another device edited first).
   */
  async putPost(
    feedId: string,
    authKey: Uint8Array,
    postId: string,
    body: Uint8Array,
    opts: { rev?: number; signal?: AbortSignal } = {},
  ): Promise<void> {
    const res = await this.send(authKey, "PUT", this.postPath(feedId, postId, opts.rev), {
      body,
      signal: opts.signal,
    });
    if (res.status === 204) return;
    throw await relayError(res, "put-post-failed");
  }

  /** Fetch a post body at a revision. Returns null on 404 (never posted,
   * deleted, or that revision has since been replaced by an edit). */
  async getPostBody(
    feedId: string,
    authKey: Uint8Array,
    postId: string,
    opts: { rev?: number; signal?: AbortSignal } = {},
  ): Promise<ArrayBuffer | null> {
    const res = await this.send(authKey, "GET", this.postPath(feedId, postId, opts.rev), {
      signal: opts.signal,
    });
    if (res.status === 200) return await res.arrayBuffer();
    if (res.status === 404) return null;
    throw await relayError(res, "get-post-failed");
  }

  /** Upload one sealed attachment for a post. Upload attachments first, then
   * the post that names them: the relay discards attachments whose post never
   * arrives. */
  async putBlob(
    feedId: string,
    authKey: Uint8Array,
    postId: string,
    blobId: string,
    body: Uint8Array,
    signal?: AbortSignal,
    /** Called with 0..1 as the bytes go out (browsers only). */
    onProgress?: (fraction: number) => void,
  ): Promise<void> {
    const path = `/feeds/${feedId}/posts/${postId}/blobs/${blobId}`;
    const res =
      onProgress && typeof XMLHttpRequest !== "undefined"
        ? await this.upload(authKey, path, body, onProgress, signal)
        : await this.send(authKey, "PUT", path, { body, signal });
    if (res.status === 204) return;
    throw await relayError(res, "put-blob-failed");
  }

  /** Fetch one sealed attachment. Returns null on 404 (its post was deleted). */
  async getBlob(
    feedId: string,
    authKey: Uint8Array,
    postId: string,
    blobId: string,
    signal?: AbortSignal,
  ): Promise<ArrayBuffer | null> {
    const res = await this.send(authKey, "GET", `/feeds/${feedId}/posts/${postId}/blobs/${blobId}`, {
      signal,
    });
    if (res.status === 200) return await res.arrayBuffer();
    if (res.status === 404) return null;
    throw await relayError(res, "get-blob-failed");
  }

  /** Pin or unpin a post for every device. Setting the state it already has
   * is not an error. */
  async setPinned(
    feedId: string,
    authKey: Uint8Array,
    postId: string,
    pinned: boolean,
    signal?: AbortSignal,
  ): Promise<void> {
    const res = await this.send(authKey, pinned ? "PUT" : "DELETE", `/feeds/${feedId}/posts/${postId}/pin`, {
      signal,
    });
    if (res.status === 204) return;
    throw await relayError(res, "pin-failed");
  }

  /**
   * Delete a post (and its attachments) for every device. The relay keeps a
   * tombstone row so other devices learn of it. 204 and 404 both resolve: the
   * goal is "gone", and a post that is already gone satisfies it.
   */
  async deletePost(feedId: string, authKey: Uint8Array, postId: string, signal?: AbortSignal): Promise<void> {
    const res = await this.send(authKey, "DELETE", `/feeds/${feedId}/posts/${postId}`, { signal });
    if (res.status === 204 || res.status === 404) return;
    throw await relayError(res, "delete-post-failed");
  }

  /** Every row that changed after `since`, ascending by seq, tombstones
   * included. The relay pages its answer; this follows the pages to the end.
   * The web client only sweeps history with this; live updates ride `watch`.
   * The Worker strips the query before signing. */
  async listPosts(
    feedId: string,
    authKey: Uint8Array,
    opts: { since?: number; signal?: AbortSignal } = {},
  ): Promise<PostRow[]> {
    const out: PostRow[] = [];
    let since = Math.floor(opts.since ?? 0);
    for (;;) {
      const path = `/feeds/${feedId}/posts?since=${since}`;
      const res = await this.send(authKey, "GET", path, { signal: opts.signal });
      if (res.status !== 200) {
        throw await relayError(res, "list-posts-failed");
      }
      const parsed = (await res.json()) as { posts?: unknown[]; more?: boolean };
      const page = (parsed.posts ?? [])
        .map((r) => (typeof r === "object" && r !== null ? postRow(r as Record<string, unknown>) : null))
        .filter((r): r is PostRow => r !== null);
      out.push(...page);
      const last = page.length ? page[page.length - 1].seq : since;
      if (!parsed.more || last <= since) return out;
      since = last;
    }
  }

  /**
   * Live feed events over the /ws WebSocket. Yields `post` frames (a replay of
   * every row with seq > getSince() on connect, then each change as it
   * happens: new post, edit, pin, delete) and `member` frames (join/leave).
   * The caller still GETs each post body.
   *
   * A browser WebSocket can't set an Authorization header, so the auth-key MAC
   * rides the `?auth=` query. On any drop the generator sleeps with doubling
   * backoff and reconnects with a freshly signed URL and the caller's current
   * cursor (`getSince` is read at each connect).
   *
   * A socket that fails before opening gives no status, so one signed GET
   * finds out why. If the relay says the channel is unknown (401
   * `unauthorized`) the generator throws: retrying cannot help and every try
   * counts against this network's address. If it says 429 the generator waits
   * the throttle out. Otherwise it stops only when `signal` aborts.
   */
  async *watch(
    feedId: string,
    authKey: Uint8Array,
    opts: { getSince: () => number; signal: AbortSignal; onState?: (state: LinkState) => void },
  ): AsyncGenerator<FeedFrame> {
    const { getSince, signal, onState } = opts;
    const barePath = `/feeds/${feedId}/ws`;
    let backoff = WS_RECONNECT_MIN_MS;

    while (!signal.aborted) {
      // The cursor is part of what is signed, so it goes in before the auth.
      const path = `${barePath}?since=${getSince()}`;
      const ws = new WebSocket(`${this.wsUrl(path)}&auth=${feedAuthEnvelope(authKey, path)}`);

      const queue: FeedFrame[] = [];
      let opened = false;
      let dead = false;
      let wake: (() => void) | null = null;
      let pingTimer: ReturnType<typeof setInterval> | null = null;
      const ping = () => {
        if (wake) {
          const w = wake;
          wake = null;
          w();
        }
      };
      ws.onopen = () => {
        opened = true;
        backoff = WS_RECONNECT_MIN_MS;
        onState?.("live");
        pingTimer = setInterval(() => {
          if (ws.readyState === ws.OPEN) ws.send("ping");
        }, WS_PING_INTERVAL_MS);
      };
      ws.onmessage = (ev: MessageEvent) => {
        const frame = parseFrame(ev.data);
        if (frame) {
          queue.push(frame);
          ping();
        }
      };
      const die = () => {
        dead = true;
        ping();
      };
      ws.onerror = ws.onclose = die;
      signal.addEventListener("abort", die, { once: true });

      try {
        // Invariant: every state change (new queue item, close, abort) calls
        // ping(), and the loop re-checks queue.length / dead / aborted at the
        // top before awaiting again. So a ping() that fires while `wake` is null
        // (consumer mid-yield) is benign — the next iteration observes the change.
        while (!signal.aborted && !dead) {
          if (queue.length === 0) {
            await new Promise<void>((r) => (wake = r));
            continue;
          }
          yield queue.shift()!;
        }
      } finally {
        if (pingTimer) clearInterval(pingTimer);
        signal.removeEventListener("abort", die);
        // Detach before closing so our own close() can't re-enter the loop.
        ws.onopen = ws.onmessage = ws.onerror = ws.onclose = null;
        try {
          ws.close();
        } catch {
          // already closed
        }
      }

      if (signal.aborted) break;
      onState?.("reconnecting");
      let wait = backoff;
      if (!opened) {
        try {
          await this.getMeta(feedId, authKey, signal);
        } catch (e) {
          if (signal.aborted) break;
          if (isAuthFailure(e)) throw e;
          if (isThrottled(e)) {
            onState?.("throttled");
            wait = Math.max(wait, throttleWaitMs(e));
          }
          // anything else (offline, 5xx): plain backoff
        }
      }
      await sleep(wait, signal);
      backoff = Math.min(backoff * 2, WS_RECONNECT_MAX_MS);
    }
  }
}
