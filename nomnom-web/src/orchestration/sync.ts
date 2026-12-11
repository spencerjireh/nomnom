// SYNC = bring this device's copy of the feed up to date and keep it there.
//
// The relay keeps one row per post and stamps a row with the next value of a
// feed-wide counter (`seq`) every time the post changes: created, edited,
// pinned, unpinned, deleted. So "everything with seq above my cursor" is
// exactly what this device has not applied yet, however long it was away.
//
//   1. Catch up: list the rows above the cursor and resolve them (a few at a
//      time). One batch, so a reload after a week applies as one update.
//   2. Stay live: hold the WebSocket, which replays anything above the cursor
//      on (re)connect and then pushes each change as it happens.
//
// Resolving a row means deciding what it changes: a tombstone removes the
// post; a row at the revision we already hold only changed its pin; anything
// else is fetched, opened (signature, and that it is the post and revision we
// asked for), and checked against the roster. The cursor only moves past a
// row once that row is applied or known to be unusable, never past a row that
// failed to download.
//
// Mirrors nomnom.py's feed sync, which long-polls the same rows.

import { cryptoClient } from "../worker/cryptoClient";
import {
  feedContext,
  knownIdentities,
  pinMember,
  refreshRoster,
  type FeedContext,
  type PinHooks,
} from "./feed-actions";
import { WS_RECONNECT_MIN_MS } from "../config";
import { sleep } from "../util/sleep";
import { mapLimit } from "../util/concurrency";
import { isAuthFailure } from "../relay/errors";
import type { PostChanges } from "../state/postStore";
import type { Post } from "../crypto/feeds";
import type { LinkState, PostRow } from "../relay/feed-client";
import type { Channel, FeedPost, Identity, Member } from "../types";

// Fetch + decrypt this many posts at once while catching up. Post bodies are
// text only, so this is about round-trips, not memory.
const CATCH_UP_CONCURRENCY = 6;

export interface SyncParams {
  feed: Channel;
  identity: Identity;
  hooks: PinHooks;
  /** The cursor the cache was loaded with. */
  cursor: number;
  /** The post this device currently holds for an id, if any (the store). */
  getPost: (sid: string) => FeedPost | undefined;
  /** Apply a step: store and cache it. Awaited, so the cursor on disk never
   * runs ahead of the posts on disk. */
  onChanges: (changes: PostChanges) => void | Promise<void>;
  onRoster?: (roster: Member[]) => void;
  /** The live connection opened, dropped, or is being throttled. */
  onLink?: (state: LinkState) => void;
  signal: AbortSignal;
  /** Test seam: pre-built context (key + client). */
  ctx?: FeedContext;
}

/** What one row turned out to mean. `retry` = could not be downloaded; do not
 * move the cursor past it. */
type Resolved =
  | { kind: "put"; post: FeedPost }
  | { kind: "remove"; sid: string }
  | { kind: "skip" }
  | { kind: "retry" };

/** Runs until aborted. Rejects (with the relay's 401) if the relay does not
 * know this channel: the caller should tell the user rather than keep asking. */
export async function runSync(p: SyncParams): Promise<void> {
  const ctx = p.ctx ?? feedContext(p.feed, p.identity);
  const feedId = ctx.feed.feed_id;
  let cursor = p.cursor;
  let roster: Member[] = p.feed.members_cache ?? [];

  // Identities already considered this session (seeded from the cache), so a
  // member frame for a known device is not pinned twice.
  const known = knownIdentities(p.feed);

  // One roster fetch up front so devices already present are known before any
  // post is resolved. Non-fatal (member frames take over from here) unless the
  // relay does not know the channel at all.
  try {
    roster = await refreshRoster(ctx, p.hooks, p.signal, known);
    p.onRoster?.(roster);
  } catch (e) {
    if (p.signal.aborted) return;
    if (isAuthFailure(e)) throw e;
  }

  /** The author's name, or null if the post must be dropped: its signing key
   * is not the one the roster has for that device. */
  const authorName = async (post: Post): Promise<string | null> => {
    if (post.smid === ctx.feed.member_id) {
      return post.sik === p.identity.sig_pub ? p.identity.name : null;
    }
    // A post can beat its author's join frame only across a reconnect; if the
    // author is unknown, one plain roster fetch names them.
    if (!roster.some((m) => m.member_id === post.smid)) {
      try {
        roster = await ctx.client.listMembers(feedId, ctx.authKey, { signal: p.signal });
        p.onRoster?.(roster);
      } catch {
        // name stays unknown
      }
    }
    const found = roster.find((m) => m.member_id === post.smid);
    if (!found) return "(unknown)";
    if (found.identity_pubkey && found.identity_pubkey !== post.sik) return null;
    return found.name || "(unknown)";
  };

  const resolve = async (row: PostRow): Promise<Resolved> => {
    const sid = row.post_id;
    if (row.deleted) return { kind: "remove", sid };

    const have = p.getPost(sid);
    if (have && have.rev === row.rev) {
      // Same revision: only the pin (or nothing, on a replay) changed.
      const pinned = row.pinned === 1;
      if (have.pinned === pinned && have.seq === row.seq) return { kind: "skip" };
      return { kind: "put", post: { ...have, pinned, seq: row.seq } };
    }

    let raw: ArrayBuffer | null;
    try {
      raw = await ctx.client.getPostBody(feedId, ctx.authKey, sid, { rev: row.rev, signal: p.signal });
    } catch {
      return { kind: "retry" };
    }
    // Edited again or deleted since this row was read; the row for that later
    // change is still ahead of the cursor.
    if (raw === null) return { kind: "skip" };

    let post: Post;
    try {
      post = await cryptoClient.feedOpen({
        feedKeyHex: ctx.feedKeyHex,
        feedId,
        blob: raw,
        expectPostId: sid,
        expectRev: row.rev,
      });
    } catch {
      return { kind: "skip" }; // foreign, tampered or unreadable
    }

    const senderName = await authorName(post);
    if (senderName === null) return { kind: "skip" }; // spoofed author
    return {
      kind: "put",
      post: {
        sid,
        rev: post.rev,
        seq: row.seq,
        smid: post.smid,
        sik: post.sik,
        senderName,
        pa: post.pa || row.created_at,
        ea: post.ea,
        text: post.text,
        att: post.att,
        pinned: row.pinned === 1,
      },
    };
  };

  /** Fold resolved rows (in seq order) into one step, stopping at the first
   * row that could not be downloaded. Returns false if it stopped early. */
  const applyRows = async (rows: PostRow[], resolved: Resolved[]): Promise<boolean> => {
    const put = new Map<string, FeedPost>();
    const remove = new Set<string>();
    let reached = cursor;
    let complete = true;
    for (let i = 0; i < rows.length; i++) {
      const r = resolved[i];
      if (r.kind === "retry") {
        complete = false;
        break;
      }
      if (r.kind === "put") {
        put.set(r.post.sid, r.post);
        remove.delete(r.post.sid);
      } else if (r.kind === "remove") {
        put.delete(r.sid);
        remove.add(r.sid);
      }
      reached = Math.max(reached, rows[i].seq);
    }
    if (reached > cursor || put.size || remove.size) {
      await p.onChanges({ put: [...put.values()], remove: [...remove], cursor: reached });
      cursor = reached;
    }
    return complete;
  };

  // 1. Catch up. Best-effort: on any failure the socket's replay covers it.
  try {
    const rows = await ctx.client.listPosts(feedId, ctx.authKey, { since: cursor, signal: p.signal });
    if (p.signal.aborted) return;
    const resolved = await mapLimit(rows, CATCH_UP_CONCURRENCY, (row) =>
      p.signal.aborted ? Promise.resolve<Resolved>({ kind: "retry" }) : resolve(row),
    );
    if (p.signal.aborted) return;
    await applyRows(rows, resolved);
  } catch (e) {
    if (p.signal.aborted) return;
    if (isAuthFailure(e)) throw e;
  }

  // 2. Stay live. The generator reconnects by itself on transport drops; a
  // throw from the loop body would otherwise end the watch for the session.
  while (!p.signal.aborted) {
    try {
      for await (const frame of ctx.client.watch(feedId, ctx.authKey, {
        getSince: () => cursor,
        signal: p.signal,
        onState: p.onLink,
      })) {
        if (frame.type === "member") {
          const m = frame.member;
          roster = roster.filter((x) => x.member_id !== m.member_id);
          if (frame.action === "join") {
            roster = [...roster, m];
            pinMember(m, ctx, p.hooks, known);
          }
          p.onRoster?.(roster);
          continue;
        }
        if (frame.seq <= cursor) continue; // already applied
        const row: PostRow = frame;
        // Not downloaded: drop the socket so the reconnect replays from the
        // cursor, rather than applying a later row ahead of this one.
        if (!(await applyRows([row], [await resolve(row)]))) break;
      }
      if (p.signal.aborted) break;
    } catch (e) {
      if (p.signal.aborted) break;
      if (isAuthFailure(e)) throw e; // the channel is gone: stop asking
    }
    await sleep(WS_RECONNECT_MIN_MS, p.signal);
  }
}
