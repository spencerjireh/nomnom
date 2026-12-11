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
import { runEdit, runPost, type PostFile } from "../orchestration/post";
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
import { friendlyRelayMessage, isAuthFailure, isThrottled } from "../relay/errors";
import { CHANNEL_NAME, DEFAULT_RELAY_URL, RELAY_THROTTLED_WAIT_MS } from "../config";
import { sleep } from "../util/sleep";
import { downloadBlob } from "../util/dom";
import { newId } from "../util/ids";
import type { Attachment } from "../crypto/feeds";
import type { Channel, FeedPost, RelayConfig } from "../types";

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

  const cached = await postStore.load(feed.feed_id);
  if (signal.aborted) return; // StrictMode unmount / re-join: don't clobber
  useStore.getState().setPosts(cached.posts);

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
        setError(friendlyRelayMessage(e));
        await sleep(RELAY_THROTTLED_WAIT_MS, signal);
        if (signal.aborted) return;
        continue;
      }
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
      signal,
    });
  } catch (e) {
    if (signal.aborted) return;
    if (isAuthFailure(e)) {
      setError(CHANNEL_GONE);
      return;
    }
    // The sync loop self-heals on transient errors, so any other rejection
    // is a bug: surface it without wedging the UI.
    console.warn("nomnom: sync stopped:", friendlyRelayMessage(e));
  }
}

/** Publish a post. It shows in the feed at once as a pending row with a
 * progress bar; on failure that row keeps the error (and can be dismissed).
 * Resolves true if the post was published. Never throws. */
export async function createPost(text: string, files: PostFile[]): Promise<boolean> {
  const s = useStore.getState();
  const feed = s.channel;
  if (!s.identity || !feed) return false;
  const id = newId();
  s.addPending({
    id,
    text,
    files: files.map((f) => ({ name: f.name, size: f.size })),
    at: Date.now(),
    progress: 0,
  });
  const abort = new AbortController();
  s.beginSend(abort);
  try {
    const post = await runPost({
      feed,
      identity: s.identity,
      text,
      files,
      hooks: pinHooks(),
      onProgress: (f) => useStore.getState().patchPending(id, { progress: f }),
      onRoster: (roster) => useStore.getState().patchChannel({ members_cache: roster }),
      signal: abort.signal,
    });
    // The relay may already have told us about our own post; that copy knows
    // its `seq`, so keep it.
    if (!useStore.getState().posts[post.sid]) await applyChanges(feed.feed_id, { put: [post] });
    useStore.getState().removePending(id);
    return true;
  } catch (e) {
    const msg = abort.signal.aborted ? "canceled" : friendlyRelayMessage(e);
    useStore.getState().patchPending(id, { error: msg });
    return false;
  } finally {
    useStore.getState().endSend();
  }
}

/** Drop a failed pending post from the feed. */
export function dismissPending(id: string): void {
  useStore.getState().removePending(id);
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
  if (s.identity) await leaveFeed(feed, s.identity);
  useStore.getState().leaveChannel();
  await postStore.clear(feed.feed_id);
}

/** Wipe this browser: identity, channel, pins, cached posts. */
export async function resetDevice(): Promise<void> {
  useStore.getState().factoryReset();
  await postStore.clear();
}
