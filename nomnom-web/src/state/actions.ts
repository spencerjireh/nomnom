// Bridges the framework-free feed orchestration to the store and the post
// cache. Module-level (not a hook): every function reads state imperatively
// via useStore.getState(), so each has a stable identity that components and
// effects can depend on directly.
//
// Every change to the posts goes through `applyChanges`, which updates the
// store (what the screen shows) and the cache (what the next load shows)
// together.

import { useStore } from "./store";
import { postStore, type PostChanges } from "./postStore";
import { runSync } from "../orchestration/sync";
import { runEdit, runPost } from "../orchestration/post";
import {
  openFeed,
  joinFeed,
  leaveFeed,
  feedContext,
  memberCard,
  refreshRoster,
  type PinHooks,
} from "../orchestration/feed-actions";
import { normalizePassword, normalizeRelayUrl } from "../crypto/channel";
import { cryptoClient } from "../worker/cryptoClient";
import { friendlyRelayMessage, isAuthFailure, isThrottled, isTransient } from "../relay/errors";
import { throttleWaitMs, type LinkState } from "../relay/feed-client";
import { CHANNEL_NAME, DEFAULT_RELAY_URL } from "../config";
import { sleep } from "../util/sleep";
import { downloadBlob } from "../util/dom";
import { newId, randomToken } from "../util/ids";
import type { Attachment } from "../crypto/feeds";
import type { Channel, FeedPost, OutboxEntry, OutboxFile, PendingPost, RelayConfig } from "../types";

function pinHooks(): PinHooks {
  return {
    isPinned: (sigPub) => useStore.getState().isPinned(sigPub),
    pinPeer: (sigPub, name) => useStore.getState().pinPeer(sigPub, name),
  };
}

const CHANNEL_GONE =
  "The relay no longer has this channel. Leave it in Settings, then join again with its password.";

/** Apply a change to the posts of `feedId`: screen first, then cache. A change
 * for a channel this device has since left is dropped. */
async function applyChanges(feedId: string, changes: PostChanges): Promise<void> {
  if (useStore.getState().channel?.feed_id !== feedId) return;
  useStore.getState().applyPostChanges(changes);
  await postStore.apply(feedId, changes);
}

/** The channel and identity, or a thrown error a card can show. */
function current() {
  const s = useStore.getState();
  if (!s.identity || !s.channel) throw new Error("no channel");
  return { identity: s.identity, feed: s.channel };
}

/**
 * Keep the channel's feed current for as long as it is on screen. Caller owns
 * the AbortController (a useEffect cleanup).
 *
 * The cached posts are shown first, with no network at all. Then one signed
 * request finds out whether the relay still knows the channel, and the sync
 * loop takes over from the cache's cursor.
 */
export async function startSync(feed: Channel, signal: AbortSignal): Promise<void> {
  const s = useStore.getState();
  if (!s.identity) return;
  const identity = s.identity;
  const setError = (msg: string | null) => useStore.getState().setChannelError(msg);
  // The connection came up, dropped, or is being throttled. Coming up is also
  // the moment to send whatever was written while it was down.
  const setLink = (link: LinkState) => {
    if (signal.aborted) return;
    useStore.getState().setLink(link);
    if (link === "live") drainOutbox();
  };

  const cached = await postStore.load(feed.feed_id);
  if (signal.aborted) return; // StrictMode unmount / re-join: don't clobber
  useStore.getState().setPosts(cached.posts);
  await loadOutbox(feed.feed_id);
  if (signal.aborted) return;
  drainOutbox();

  // A channel that is gone (deleted, or the relay was reset) answers 401
  // forever, and every further request would count against this network's
  // address in the relay's throttle, so stop and say so. A 429 means the
  // address is already throttled: wait it out. Anything else (offline, 5xx)
  // falls through; the sync loop self-heals.
  const probe = feedContext(feed, identity);
  for (;;) {
    try {
      await probe.client.getMeta(feed.feed_id, probe.authKey, signal);
      setError(null);
    } catch (e) {
      if (signal.aborted) return;
      if (isAuthFailure(e)) {
        setError(CHANNEL_GONE);
        return;
      }
      if (isThrottled(e)) {
        setLink("throttled");
        setError(friendlyRelayMessage(e));
        await sleep(throttleWaitMs(e), signal);
        if (signal.aborted) return;
        continue;
      }
      setLink("reconnecting"); // offline or the relay is down: sync keeps trying
    }
    break;
  }

  try {
    await runSync({
      feed,
      identity,
      hooks: pinHooks(),
      cursor: cached.cursor,
      getPost: (sid) => useStore.getState().posts[sid],
      onChanges: (changes) => applyChanges(feed.feed_id, changes),
      onRoster: (roster) => useStore.getState().patchChannel({ members_cache: roster }),
      onLink: setLink,
      signal,
    });
  } catch (e) {
    if (signal.aborted) return;
    if (isAuthFailure(e)) {
      setLink("reconnecting");
      setError(CHANNEL_GONE);
      return;
    }
    // The sync loop self-heals on transient errors, so any other rejection
    // is a bug: surface it without wedging the UI.
    console.warn("nomnom: sync stopped:", friendlyRelayMessage(e));
  }
}

// ---------------------------------------------------------------------------
// The outbox. A post is written to disk the moment it is posted and sent from
// there, one at a time and oldest first, so nothing typed is lost to a dropped
// connection, a reload, or a closed tab.
//
//   - Could not reach the relay (or it is busy): the post waits and is tried
//     again by itself: after a pause, when the browser comes back online, and
//     when the live connection reopens.
//   - The relay refused it (too big, channel full): it stays, marked failed,
//     until the user retries or discards it. Later posts go out past it.
//
// `queue` is the in-memory copy of what is on disk, for the channel on screen.

let queue: OutboxEntry[] = [];
let queueFeedId: string | null = null;
let draining: Promise<void> | null = null;
let retryTimer: ReturnType<typeof setTimeout> | null = null;
const canceled = new Set<string>();

const OUTBOX_RETRY_MIN_MS = 5_000;
const OUTBOX_RETRY_MAX_MS = 60_000;

function pendingRow(e: OutboxEntry, state: PendingPost["state"] = "queued"): PendingPost {
  return {
    id: e.id,
    text: e.text,
    files: e.files.map((f) => ({ name: f.name, size: f.size })),
    at: e.at,
    state,
    progress: 0,
  };
}

function stopRetryTimer(): void {
  if (retryTimer !== null) clearTimeout(retryTimer);
  retryTimer = null;
}

function retryLater(tries: number): void {
  stopRetryTimer();
  const wait = Math.min(OUTBOX_RETRY_MAX_MS, OUTBOX_RETRY_MIN_MS * 2 ** Math.max(0, tries - 1));
  retryTimer = setTimeout(() => {
    retryTimer = null;
    drainOutbox();
  }, wait);
}

/** Forget the in-memory outbox (the channel is being left or wiped). */
function dropOutbox(): void {
  stopRetryTimer();
  useStore.getState().posting.abort?.abort();
  queue = [];
  queueFeedId = null;
}

/** Read what was waiting when the app was last open, and show it. */
async function loadOutbox(feedId: string): Promise<void> {
  let stored: OutboxEntry[] = [];
  try {
    stored = await postStore.outboxList(feedId);
  } catch {
    // no storage: the outbox lives in memory for this session
  }
  if (useStore.getState().channel?.feed_id !== feedId) return;
  // Keep anything posted in the moment between page load and this read.
  const fresh = queueFeedId === feedId ? queue.filter((e) => !stored.some((x) => x.id === e.id)) : [];
  queue = [...stored, ...fresh];
  queueFeedId = feedId;
  const sending = useStore.getState().posting.sending;
  useStore.getState().setPending(
    [...queue].reverse().map((e) => pendingRow(e, e.id === sending ? "sending" : "queued")),
  );
}

/** Send one entry. Resolves "sent", "waiting" (stop: try the whole queue again
 * later), or "failed" (leave it; carry on with the next). */
async function sendOne(feed: Channel, entry: OutboxEntry): Promise<"sent" | "waiting" | "failed"> {
  const identity = useStore.getState().identity;
  if (!identity) return "waiting";
  const resume = entry.tries > 0;
  entry.tries += 1;
  // Recorded before the request goes out: if the page dies mid-send, the next
  // run must know to ask the relay whether this post got through.
  await postStore.outboxPut(feed.feed_id, entry).catch(() => {});
  if (!queue.includes(entry)) {
    // Discarded during that write: make sure it is gone from disk, send nothing.
    await postStore.outboxRemove(feed.feed_id, entry.id).catch(() => {});
    return "failed";
  }

  const abort = new AbortController();
  const store = useStore.getState();
  store.beginSend(entry.id, abort);
  store.patchPending(entry.id, { state: "sending", progress: 0, error: undefined });
  try {
    const post = await runPost({
      feed,
      identity,
      text: entry.text,
      files: entry.files.map((f) => ({
        name: f.name,
        size: f.size,
        mime: f.mime,
        read: () => f.data.arrayBuffer(),
      })),
      postId: entry.postId,
      resume,
      hooks: pinHooks(),
      onProgress: (f) => useStore.getState().patchPending(entry.id, { progress: f }),
      onRoster: (roster) => useStore.getState().patchChannel({ members_cache: roster }),
      signal: abort.signal,
    });
    await forget(feed.feed_id, entry.id);
    // The relay may already have told us about our own post; that copy knows
    // its `seq`, so keep it.
    if (!useStore.getState().posts[post.sid]) await applyChanges(feed.feed_id, { put: [post] });
    return "sent";
  } catch (e) {
    if (canceled.delete(entry.id) || !queue.includes(entry)) return "failed"; // already removed
    if (isTransient(e)) {
      useStore.getState().patchPending(entry.id, { state: "waiting", error: friendlyRelayMessage(e) });
      return "waiting";
    }
    useStore.getState().patchPending(entry.id, { state: "failed", error: friendlyRelayMessage(e) });
    return "failed";
  } finally {
    if (useStore.getState().posting.sending === entry.id) useStore.getState().endSend();
  }
}

/** Remove an entry everywhere: memory, disk, screen. */
async function forget(feedId: string, id: string): Promise<void> {
  queue = queue.filter((e) => e.id !== id);
  useStore.getState().removePending(id);
  await postStore.outboxRemove(feedId, id).catch(() => {});
}

async function drain(): Promise<void> {
  for (;;) {
    const feed = useStore.getState().channel;
    if (!feed || queueFeedId !== feed.feed_id) return;
    const failed = new Set(
      useStore.getState().pending.filter((p) => p.state === "failed").map((p) => p.id),
    );
    const next = queue.find((e) => !failed.has(e.id));
    if (!next) return;
    if ((await sendOne(feed, next)) === "waiting") {
      retryLater(next.tries);
      return;
    }
  }
}

/** Send whatever is waiting. Safe to call at any time and from anywhere: one
 * run at a time in this tab, and (where the browser can say) across tabs. */
export function drainOutbox(): void {
  if (draining) return;
  stopRetryTimer();
  const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
  const run = locks
    ? locks.request("nomnom-outbox", { ifAvailable: true }, async (lock) => {
        if (lock) await drain();
        else retryLater(1); // another tab is sending; look again shortly
      })
    : drain();
  draining = Promise.resolve(run)
    .catch((e) => console.warn("nomnom: outbox stopped:", e))
    .finally(() => {
      draining = null;
    });
}

/** Resolves once the outbox has nothing more it can do right now. For tests. */
export async function outboxIdle(): Promise<void> {
  while (draining) await draining;
}

if (typeof window !== "undefined") window.addEventListener("online", () => drainOutbox());

/** Publish a post. It is saved to the outbox and shown in the feed at once,
 * then sent; the composer does not wait. Resolves false only if there is no
 * channel to post to. Never throws. */
export async function createPost(text: string, files: OutboxFile[]): Promise<boolean> {
  const s = useStore.getState();
  const feed = s.channel;
  if (!s.identity || !feed) return false;
  const entry: OutboxEntry = {
    id: newId(),
    postId: randomToken(12),
    text,
    files,
    at: Date.now(),
    tries: 0,
  };
  if (queueFeedId !== feed.feed_id) {
    queue = [];
    queueFeedId = feed.feed_id;
  }
  queue.push(entry);
  s.addPending(pendingRow(entry));
  // Saved before sending starts. Without storage (a private window) the post
  // still goes out; it just would not survive a reload.
  await postStore.outboxPut(feed.feed_id, entry).catch(() => {});
  drainOutbox();
  return true;
}

/** Send a waiting or failed post now. */
export function retryPending(id: string): void {
  useStore.getState().patchPending(id, { state: "queued", error: undefined });
  drainOutbox();
}

/** Throw a pending post away: stop it if it is going out, and drop it from
 * the outbox. */
export function discardPending(id: string): void {
  const s = useStore.getState();
  const feedId = s.channel?.feed_id;
  if (s.posting.sending === id) {
    canceled.add(id);
    s.posting.abort?.abort();
  }
  queue = queue.filter((e) => e.id !== id);
  s.removePending(id);
  if (feedId) void postStore.outboxRemove(feedId, id).catch(() => {});
}

/** Replace a post's text. Throws a message the card can show; on a conflict
 * the newer version arrives by itself through sync. */
export async function editPost(sid: string, text: string): Promise<void> {
  try {
    const { identity, feed } = current();
    const post = useStore.getState().posts[sid];
    if (!post) throw new Error("this post is gone");
    const next = await runEdit({ feed, identity, post, text });
    await applyChanges(feed.feed_id, { put: [next] });
  } catch (e) {
    throw new Error(friendlyRelayMessage(e));
  }
}

/** Pin or unpin a post for every device. Throws a message the card can show. */
export async function pinPost(sid: string, pinned: boolean): Promise<void> {
  try {
    const { identity, feed } = current();
    const ctx = feedContext(feed, identity);
    await ctx.client.setPinned(feed.feed_id, ctx.authKey, sid, pinned);
    const post = useStore.getState().posts[sid];
    if (post) await applyChanges(feed.feed_id, { put: [{ ...post, pinned }] });
  } catch (e) {
    throw new Error(friendlyRelayMessage(e));
  }
}

/** Delete a post, text and files, from the relay and so from every device.
 * Throws a message the card can show. */
export async function deletePost(sid: string): Promise<void> {
  try {
    const { identity, feed } = current();
    const ctx = feedContext(feed, identity);
    await ctx.client.deletePost(feed.feed_id, ctx.authKey, sid);
    await applyChanges(feed.feed_id, { remove: [sid] });
  } catch (e) {
    throw new Error(friendlyRelayMessage(e));
  }
}

// One download per attachment at a time, however many places ask for it.
const inFlight = new Map<string, Promise<ArrayBuffer>>();

/** An attachment's bytes: from the cache if it has them, else fetched from
 * the relay, decrypted, and checked against the size and hash the post's
 * author signed. Small ones are cached. Throws a message a card can show. */
export function attachmentBytes(post: FeedPost, att: Attachment): Promise<ArrayBuffer> {
  const key = `${post.sid}/${att.bid}`;
  const running = inFlight.get(key);
  if (running) return running;
  const job = (async () => {
    try {
      const { identity, feed } = current();
      const cached = await postStore.getBlob(feed.feed_id, post.sid, att.bid);
      if (cached) return cached;
      const ctx = feedContext(feed, identity);
      const raw = await ctx.client.getBlob(feed.feed_id, ctx.authKey, post.sid, att.bid);
      if (raw === null) throw new Error("this file is no longer on the relay");
      const data = await cryptoClient.blobOpen({
        feedKeyHex: ctx.feedKeyHex,
        blob: raw,
        attachment: { fs: att.fs, ch: att.ch },
      });
      // Only for a post still in the feed: a delete that landed meanwhile has
      // already cleared this post's cache entries.
      if (useStore.getState().posts[post.sid]) {
        await postStore.putBlob(feed.feed_id, post.sid, att.bid, data);
      }
      return data;
    } catch (e) {
      throw new Error(friendlyRelayMessage(e));
    } finally {
      inFlight.delete(key);
    }
  })();
  inFlight.set(key, job);
  return job;
}

/** Save an attachment to the device's downloads. */
export async function downloadAttachment(post: FeedPost, att: Attachment): Promise<void> {
  downloadBlob(att.fn, await attachmentBytes(post, att));
}

/** How much of the relay's storage limit the channel uses, or null if the
 * relay cannot be asked right now. */
export async function storageUsage(): Promise<{ used: number; quota: number } | null> {
  try {
    const { identity, feed } = current();
    const ctx = feedContext(feed, identity);
    const meta = await ctx.client.getMeta(feed.feed_id, ctx.authKey);
    return typeof meta.used === "number" && typeof meta.quota === "number"
      ? { used: meta.used, quota: meta.quota }
      : null;
  } catch {
    return null;
  }
}

/** Stretch a password into channel keys in the crypto worker. Validates the
 * password first so a too-short one fails instantly, not after the stretch. */
async function deriveKeys(password: string, relayUrl: string) {
  normalizePassword(password);
  return cryptoClient.deriveChannel({ password, relayUrl });
}

/** Create the channel a password names on `relay`. Only the relay's owner can:
 * it takes the relay secret, which is used for this one request and not kept.
 * Throws on failure, including when the channel already exists. */
export async function createChannel(relay: RelayConfig, password: string): Promise<Channel> {
  const s = useStore.getState();
  if (!s.identity) throw new Error("no identity");
  const url = normalizeRelayUrl(relay.url.trim() || DEFAULT_RELAY_URL);
  const keys = await deriveKeys(password, url);
  const feed = await openFeed({
    identity: s.identity,
    relay: { url, secret: relay.secret.trim() },
    keys,
    name: CHANNEL_NAME,
  });
  useStore.getState().setChannel(feed);
  return feed;
}

/** Add this device to the channel a password names. Needs nothing else: no
 * relay secret, nothing to paste. `relayUrl` is for local development. */
export async function joinChannel(password: string, relayUrl?: string): Promise<Channel> {
  const s = useStore.getState();
  if (!s.identity) throw new Error("no identity");
  const url = normalizeRelayUrl(relayUrl?.trim() || DEFAULT_RELAY_URL);
  const keys = await deriveKeys(password, url);
  const feed = await joinFeed({
    identity: s.identity,
    relayUrl: url,
    keys,
    name: CHANNEL_NAME,
    hooks: pinHooks(),
  });
  useStore.getState().setChannel(feed);
  return feed;
}

/** Rename this device, here and on the channel's roster so the other devices
 * see it. Throws if the relay cannot be told; the local name is kept anyway. */
export async function renameDevice(name: string): Promise<void> {
  useStore.getState().setName(name);
  const s = useStore.getState();
  if (!s.identity || !s.channel) return;
  const ctx = feedContext(s.channel, s.identity);
  const card = memberCard(s.identity, s.channel.member_id);
  await ctx.client.putMember(s.channel.feed_id, ctx.authKey, s.channel.member_id, card);
  await refreshDevices();
}

/** Ask the relay for the current device list. */
export async function refreshDevices(): Promise<void> {
  const { identity, feed } = current();
  const roster = await refreshRoster(feedContext(feed, identity), pinHooks());
  useStore.getState().patchChannel({ members_cache: roster });
}

/** Take another device off the channel's roster. It still holds the password,
 * so this tidies the list; it does not lock that device out. */
export async function removeDevice(memberId: string): Promise<void> {
  const { identity, feed } = current();
  const ctx = feedContext(feed, identity);
  await ctx.client.deleteMember(feed.feed_id, ctx.authKey, memberId, undefined, true);
  await refreshDevices();
}

/** Leave the channel on this device. */
export async function leaveChannel(): Promise<void> {
  const s = useStore.getState();
  const feed = s.channel;
  if (!feed) return;
  dropOutbox();
  if (s.identity) await leaveFeed(feed, s.identity);
  useStore.getState().leaveChannel();
  await postStore.clear(feed.feed_id);
}

/** Wipe this browser: identity, channel, pins, cached posts. */
export async function resetDevice(): Promise<void> {
  dropOutbox();
  useStore.getState().factoryReset();
  await postStore.clear();
}
