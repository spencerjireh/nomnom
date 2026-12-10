// HISTORY = rebuild the channel timeline from the relay on load. The relay
// keeps the channel's encrypted posts, so a page refresh can re-fetch, decrypt
// and reconstruct the timeline (sent AND received) instead of starting blank.
// Nothing is persisted locally; attachment bytes are not fetched at all until
// a row is saved.
//
// This is a one-shot sweep, distinct from the live watch (runReceive): it
// lists every row since seq 0, skips tombstones, and unlike the live watch it
// INCLUDES our own posts (as `send` rows), since after a refresh the original
// in-memory send rows are gone.

import { cryptoClient } from "../worker/cryptoClient";
import { feedContext, type FeedContext } from "./feed-actions";
import { postToEntries, resolveSender } from "./post-map";
import { mapLimit } from "../util/concurrency";
import type { Post } from "../crypto/feeds";
import type { Feed, Identity, Member, TimelineEntry } from "../types";

// Fetch + decrypt this many posts at once during the rebuild. Overlaps the
// relay round-trips; the decrypts still serialize behind the single crypto
// worker. Post bodies are text only, so memory is not a concern.
const HISTORY_FETCH_CONCURRENCY = 6;

export interface HistoryParams {
  feed: Feed;
  identity: Identity;
  signal: AbortSignal;
  /** Test seam: pre-built context (key + client). Defaults to feedContext(feed, identity). */
  ctx?: FeedContext;
}

export interface HistoryResult {
  /** Newest-first, matching the store's timeline convention. */
  rows: TimelineEntry[];
  /** seq to resume the live watch from: the newest change that existed at
   * sweep time, so runReceive won't re-emit anything we just rebuilt. */
  maxCursor: number;
  /** slot id -> revision for every post rebuilt, for runReceive's `seen`. */
  revs: Map<string, number>;
}

/** Rebuild the timeline from the relay's posts. Best-effort: any relay or
 * decode failure yields the rows gathered so far (or none); the live watch
 * still takes over, and the next refresh re-sweeps from scratch. */
export async function runHistory(p: HistoryParams): Promise<HistoryResult> {
  const ctx = p.ctx ?? feedContext(p.feed, p.identity);
  const revs = new Map<string, number>();
  const nothing = (): HistoryResult => ({ rows: [], maxCursor: p.feed.last_seq, revs });

  // Resolve sender names from the roster. Plain listMembers: pinning new
  // devices is owned by the live watch. Best-effort: fall back to the cached
  // roster if the relay is unreachable.
  let roster: Member[] = ctx.feed.members_cache ?? [];
  try {
    roster = await ctx.client.listMembers(ctx.feed.feed_id, ctx.authKey, { signal: p.signal });
  } catch {
    if (p.signal.aborted) return nothing();
    // keep the cached roster
  }

  let slots;
  try {
    slots = await ctx.client.listSlots(ctx.feed.feed_id, ctx.authKey, {
      since: 0,
      signal: p.signal,
    });
  } catch {
    return nothing();
  }

  // Resume the live watch after the newest change that existed now: computed
  // from the list, not per-post success, so a post that fails to fetch/decode
  // this round is simply absent until the next refresh (never a duplicate).
  // The relay lists ascending by seq, so the newest is last.
  const maxCursor = slots.length ? Math.max(p.feed.last_seq, slots[slots.length - 1].seq) : p.feed.last_seq;

  const built = await mapLimit(
    slots.filter((s) => !s.deleted),
    HISTORY_FETCH_CONCURRENCY,
    async (slot): Promise<TimelineEntry[]> => {
      if (p.signal.aborted) return [];

      let raw: ArrayBuffer | null;
      try {
        raw = await ctx.client.getSlot(ctx.feed.feed_id, ctx.authKey, slot.slot_id, {
          rev: slot.rev,
          signal: p.signal,
        });
      } catch {
        return []; // transient fetch failure: skip; next refresh retries
      }
      if (raw === null) return []; // edited or deleted since the list

      let post: Post;
      try {
        post = await cryptoClient.feedOpen({
          feedKeyHex: ctx.feedKeyHex,
          feedId: ctx.feed.feed_id,
          blob: raw,
          expectSlotId: slot.slot_id,
          expectRev: slot.rev,
        });
      } catch {
        return []; // foreign / tampered / undecryptable post
      }

      const mine = post.smid === ctx.feed.member_id;
      // Reject a changed identity key (spoof), mirroring the live watch.
      const sender = mine ? { name: "" } : resolveSender(post, roster);
      if (!sender) return [];
      revs.set(slot.slot_id, slot.rev);
      // rebuild never auto-downloads; auto_save gates live receipt only
      return postToEntries(post, { mine, peerName: sender.name, fallbackAt: slot.created_at });
    },
  );

  // The list is in change order (an edited or pinned post moves to the end);
  // the timeline is by when each post was written, newest first. The sort is
  // stable, so a post's rows stay together, text first.
  const rows = built.flat().sort((a, b) => b.at - a.at);
  return { rows, maxCursor, revs };
}
