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

import { feedAuthEnvelope, feedAuthHeader } from "../crypto/feed-auth";
import { relayAuthHeader } from "../crypto/relay-auth";
import {
  RELAY_THROTTLED_WAIT_MS,
  WS_PING_INTERVAL_MS,
  WS_RECONNECT_MAX_MS,
  WS_RECONNECT_MIN_MS,
} from "../config";
import { sleep } from "../util/sleep";
import type { Member, RelayConfig } from "../types";
import { RelayError, isAuthFailure, isThrottled } from "./errors";

export interface MintResult {
  feed_id: string;
  created_at: number;
}

export interface FeedMeta {
  created_at: number;
  last_used_at: number;
}

/** One post in the relay's index. `seq` is the feed's monotonic cursor. */
export interface SlotMeta {
  seq: number;
  slot_id: string;
  created_at: number;
}

/** A frame pushed over the /ws socket. */
export type FeedFrame =
  | { type: "post"; seq: number; slot_id: string; created_at: number }
  | { type: "member"; action: "join" | "leave"; member: Member }
  | { type: "deleted"; slot_id: string };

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
    case "post":
      if (
        typeof f.seq === "number" &&
        typeof f.slot_id === "string" &&
        typeof f.created_at === "number"
      ) {
        return { type: "post", seq: f.seq, slot_id: f.slot_id, created_at: f.created_at };
      }
      return null;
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
    case "deleted":
      if (typeof f.slot_id === "string") return { type: "deleted", slot_id: f.slot_id };
      return null;
    default:
      return null;
  }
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
    headers: {
      Authorization: relayAuthHeader(relay.secret, "POST", path),
      "Content-Type": "application/json",
    },
    body,
    signal,
  });
  if (res.status === 201) return (await res.json()) as MintResult;
  throw new RelayError(res.status, (await safeReason(res)) || "mint-failed");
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
    opts: { body?: BodyInit; contentType?: string; signal?: AbortSignal } = {},
  ): Promise<Response> {
    const headers: Record<string, string> = { Authorization: feedAuthHeader(authKey, method, path) };
    if (opts.body !== undefined) headers["Content-Type"] = opts.contentType ?? "application/octet-stream";
    return fetch(this.url(path), { method, headers, body: opts.body, signal: opts.signal });
  }

  async getMeta(feedId: string, authKey: Uint8Array, signal?: AbortSignal): Promise<FeedMeta> {
    const res = await this.send(authKey, "GET", `/feeds/${feedId}/meta`, { signal });
    if (res.status === 200) return (await res.json()) as FeedMeta;
    throw new RelayError(res.status, (await safeReason(res)) || "meta-failed");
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
    throw new RelayError(res.status, (await safeReason(res)) || "put-member-failed");
  }

  /** Leave a feed. Best-effort: never throws (mirrors _relay_delete_member). */
  async deleteMember(feedId: string, authKey: Uint8Array, memberId: string, signal?: AbortSignal): Promise<void> {
    try {
      await this.send(authKey, "DELETE", `/feeds/${feedId}/members/${memberId}`, { signal });
    } catch {
      // leave is opportunistic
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
    throw new RelayError(res.status, (await safeReason(res)) || "list-members-failed");
  }

  async putSlot(
    feedId: string,
    authKey: Uint8Array,
    slotId: string,
    body: Uint8Array,
    signal?: AbortSignal,
  ): Promise<void> {
    const res = await this.send(authKey, "PUT", `/feeds/${feedId}/slots/${slotId}`, {
      body: body as BodyInit,
      signal,
    });
    if (res.status === 204) return;
    throw new RelayError(res.status, (await safeReason(res)) || "put-slot-failed");
  }

  /** Fetch a post body. Returns null on 404 (never posted, deleted, or aged out). */
  async getSlot(
    feedId: string,
    authKey: Uint8Array,
    slotId: string,
    opts: { signal?: AbortSignal } = {},
  ): Promise<ArrayBuffer | null> {
    const res = await this.send(authKey, "GET", `/feeds/${feedId}/slots/${slotId}`, {
      signal: opts.signal,
    });
    if (res.status === 200) return await res.arrayBuffer();
    if (res.status === 404) return null;
    throw new RelayError(res.status, (await safeReason(res)) || "get-slot-failed");
  }

  /**
   * Hard-delete a post for every device. 204 and 404 both resolve: the goal is
   * "gone", and a post that is already gone satisfies it.
   */
  async deleteSlot(feedId: string, authKey: Uint8Array, slotId: string, signal?: AbortSignal): Promise<void> {
    const res = await this.send(authKey, "DELETE", `/feeds/${feedId}/slots/${slotId}`, { signal });
    if (res.status === 204 || res.status === 404) return;
    throw new RelayError(res.status, (await safeReason(res)) || "delete-slot-failed");
  }

  /** List posts with seq > `since`, ascending (the relay orders them). The
   * web client only sweeps history with this; live updates ride `watch`. The
   * Worker strips the query before signing. */
  async listSlots(
    feedId: string,
    authKey: Uint8Array,
    opts: { since?: number; signal?: AbortSignal } = {},
  ): Promise<SlotMeta[]> {
    const path = `/feeds/${feedId}/slots?since=${Math.floor(opts.since ?? 0)}`;
    const res = await this.send(authKey, "GET", path, { signal: opts.signal });
    if (res.status === 200) {
      const parsed = (await res.json()) as { slots?: SlotMeta[] };
      return parsed.slots ?? [];
    }
    throw new RelayError(res.status, (await safeReason(res)) || "list-slots-failed");
  }

  /**
   * Live feed events over the /ws WebSocket. Yields `post` (replay of seq >
   * getSince() on connect, then live), `member` (join/leave), and `deleted`
   * frames. The caller still GETs each post body.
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
    opts: { getSince: () => number; signal: AbortSignal },
  ): AsyncGenerator<FeedFrame> {
    const { getSince, signal } = opts;
    const barePath = `/feeds/${feedId}/ws`;
    let backoff = WS_RECONNECT_MIN_MS;

    while (!signal.aborted) {
      const auth = feedAuthEnvelope(authKey, "GET", barePath);
      const ws = new WebSocket(`${this.wsUrl(barePath)}?since=${getSince()}&auth=${auth}`);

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
      let wait = backoff;
      if (!opened) {
        try {
          await this.getMeta(feedId, authKey, signal);
        } catch (e) {
          if (signal.aborted) break;
          if (isAuthFailure(e)) throw e;
          if (isThrottled(e)) wait = Math.max(wait, RELAY_THROTTLED_WAIT_MS);
          // anything else (offline, 5xx): plain backoff
        }
      }
      await sleep(wait, signal);
      backoff = Math.min(backoff * 2, WS_RECONNECT_MAX_MS);
    }
  }
}

async function safeReason(res: Response): Promise<string> {
  let text: string;
  try {
    text = (await res.text()).trim();
  } catch {
    return "";
  }
  if (text.startsWith("{")) {
    try {
      const obj = JSON.parse(text);
      if (obj && typeof obj.error === "string") return obj.error;
    } catch {
      // fall through to raw text
    }
  }
  return text;
}
