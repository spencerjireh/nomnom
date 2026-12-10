// RECEIVE = watch the channel for changes. The relay pushes typed frames over
// a WebSocket: `post` (a post's row changed: created, edited, pinned or
// deleted) and `member` (a device joined or left). For each new or edited
// post, GET it at its revision, feed_open (verifies the signature and that it
// is the slot/revision asked for), then hand its timeline rows to onPost.
// Member frames keep the roster fresh (new devices are pinned). Runs until the
// signal aborts. Mirrors nomnom.py cmd_receive, which long-polls the same
// index instead.

import { cryptoClient } from "../worker/cryptoClient";
import {
  feedContext,
  knownIdentities,
  refreshRoster,
  pinMember,
  type FeedContext,
  type PinHooks,
} from "./feed-actions";
import { postToEntries, resolveSender } from "./post-map";
import { WS_RECONNECT_MIN_MS } from "../config";
import { sleep } from "../util/sleep";
import { isAuthFailure } from "../relay/errors";
import type { Post } from "../crypto/feeds";
import type { FeedFrame } from "../relay/feed-client";
import type { Feed, Identity, Member, TimelineEntry } from "../types";

export interface ReceiveParams {
  feed: Feed;
  identity: Identity;
  hooks: PinHooks;
  /** A post arrived or was edited: its rows (text first, then files). Rows
   * of an earlier revision were already dropped through onDeleted. */
  onPost: (rows: TimelineEntry[]) => void;
  /** Persist forward progress (last_seq). */
  onAdvance: (lastSeq: number) => void;
  onRoster?: (roster: Member[]) => void;
  /** Drop every row of this post: it was deleted on the relay (by any
   * device), or it was edited and its new rows follow. */
  onDeleted?: (slotId: string) => void;
  /** Posts already on the timeline, slot id -> revision (from the history
   * sweep). A frame for a post at the revision already shown is a pin change
   * or a replay, and is skipped. Updated in place. */
  seen?: Map<string, number>;
  signal: AbortSignal;
  /** Test seam: pre-built context (key + client). Defaults to feedContext(feed, identity). */
  ctx?: FeedContext;
}

/** Watch until aborted; returns the number of posts received. Rejects (with
 * the relay's 401) if the relay does not know this channel: the caller should
 * tell the user rather than keep asking. */
export async function runReceive(p: ReceiveParams): Promise<number> {
  const ctx = p.ctx ?? feedContext(p.feed, p.identity);
  const seen = p.seen ?? new Map<string, number>();
  let lastSeq = p.feed.last_seq;
  let roster: Member[] = p.feed.members_cache ?? [];
  let count = 0;

  const advance = (seq: number) => {
    if (seq > lastSeq) {
      lastSeq = seq;
      p.onAdvance(lastSeq);
    }
  };

  // Identities already considered this session (seeded from the cache), so a
  // member frame for a known device is not pinned twice.
  const known = knownIdentities(p.feed);

  // One roster fetch up front so devices already present are known before
  // any post arrives. Non-fatal (the socket's member frames take over from
  // here) unless the relay does not know the channel at all.
  try {
    roster = await refreshRoster(ctx, p.hooks, p.signal, known);
    p.onRoster?.(roster);
  } catch (e) {
    if (p.signal.aborted) return count;
    if (isAuthFailure(e)) throw e;
  }

  // Process one post frame. Returns false only on a transport failure fetching
  // the body: the caller then drops the socket so the reconnect replays from
  // the un-advanced cursor (never skipping the post by processing a later one
  // first). Everything else advances.
  const processPost = async (frame: Extract<FeedFrame, { type: "post" }>): Promise<boolean> => {
    const { seq, slot_id: slotId, rev } = frame;
    if (!slotId || seq <= lastSeq) return true;

    if (frame.deleted) {
      seen.delete(slotId);
      p.onDeleted?.(slotId);
      advance(seq);
      return true;
    }
    if (seen.get(slotId) === rev) {
      advance(seq); // pinned/unpinned, or a replay: nothing new to show
      return true;
    }

    let raw: ArrayBuffer | null;
    try {
      raw = await ctx.client.getSlot(ctx.feed.feed_id, ctx.authKey, slotId, { rev, signal: p.signal });
    } catch {
      return false;
    }
    if (raw === null) {
      // Edited again or deleted between the frame and the fetch; the frame for
      // that later change is on its way.
      advance(seq);
      return true;
    }

    let post: Post;
    try {
      post = await cryptoClient.feedOpen({
        feedKeyHex: ctx.feedKeyHex,
        feedId: ctx.feed.feed_id,
        blob: raw,
        expectSlotId: slotId,
        expectRev: rev,
      });
    } catch {
      advance(seq); // drop bad/foreign post
      return true;
    }

    const mine = post.smid === ctx.feed.member_id;
    if (mine && rev === 1) {
      // Our own new post coming back: its row is already on the timeline.
      seen.set(slotId, rev);
      advance(seq);
      return true;
    }

    let peerName = "";
    if (!mine) {
      // A post frame can beat its join frame only across a reconnect, so if
      // the sender is unknown, do a plain roster fetch to name them.
      if (!roster.some((m) => m.member_id === post.smid)) {
        try {
          roster = await ctx.client.listMembers(ctx.feed.feed_id, ctx.authKey, { signal: p.signal });
          p.onRoster?.(roster);
        } catch {
          if (p.signal.aborted) return true;
        }
      }
      const sender = resolveSender(post, roster);
      if (!sender) {
        advance(seq); // a cached identity key changed (spoof): drop
        return true;
      }
      peerName = sender.name;
    }

    // An edit replaces the rows of the revision before it.
    if (rev > 1 || seen.has(slotId)) p.onDeleted?.(slotId);
    seen.set(slotId, rev);
    count++;
    p.onPost(postToEntries(post, { mine, peerName, fallbackAt: frame.created_at }));
    advance(seq);
    return true;
  };

  const handleMember = async (frame: Extract<FeedFrame, { type: "member" }>): Promise<void> => {
    const m = frame.member;
    if (frame.action === "leave") {
      roster = roster.filter((x) => x.member_id !== m.member_id);
    } else {
      roster = [...roster.filter((x) => x.member_id !== m.member_id), m];
      pinMember(m, ctx, p.hooks, known);
    }
    p.onRoster?.(roster);
  };

  // Self-healing: the generator reconnects internally on transport drops, but a
  // throw from the consumer body (a callback) would otherwise escape and wedge
  // the watch for the rest of the session.
  while (!p.signal.aborted) {
    try {
      for await (const frame of ctx.client.watch(ctx.feed.feed_id, ctx.authKey, {
        getSince: () => lastSeq,
        signal: p.signal,
      })) {
        if (frame.type === "post") {
          if (!(await processPost(frame))) break; // drop the socket; replay from lastSeq
        } else {
          await handleMember(frame);
        }
      }
      if (p.signal.aborted) break;
    } catch (e) {
      if (p.signal.aborted) break;
      if (isAuthFailure(e)) throw e; // the channel is gone: stop asking
    }
    await sleep(WS_RECONNECT_MIN_MS, p.signal);
  }
  return count;
}
