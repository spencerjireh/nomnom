// Bridges the framework-free feed orchestration to the store. Module-level
// (not a hook): every function reads state imperatively via useStore.getState(),
// so each has a stable identity that components and effects can depend on
// directly. Each action builds an AbortController, wires pin / persistence
// callbacks to store actions, and translates results and errors into channel
// timeline rows.

import { useStore } from "./store";
import { runSend } from "../orchestration/send";
import { runReceive } from "../orchestration/receive";
import { runHistory } from "../orchestration/history";
import { openFeed, joinFeed, leaveFeed, feedContext, type PinHooks } from "../orchestration/feed-actions";
import { normalizePassword, normalizeRelayUrl } from "../crypto/channel";
import { cryptoClient } from "../worker/cryptoClient";
import { friendlyRelayMessage, isAuthFailure, isThrottled } from "../relay/errors";
import { CHANNEL_NAME, DEFAULT_RELAY_URL, RELAY_THROTTLED_WAIT_MS } from "../config";
import { sleep } from "../util/sleep";
import { downloadBlob } from "../util/dom";
import { newId } from "../util/ids";
import type { Feed } from "../types";

function pinHooks(): PinHooks {
  return {
    isPinned: (sigPub) => useStore.getState().isPinned(sigPub),
    pinPeer: (sigPub, name) => useStore.getState().pinPeer(sigPub, name),
  };
}

/** Send one payload to every other device on the channel. The bytes are read
 * lazily inside the try so a failed read (e.g. a staged file deleted from disk
 * before send) surfaces as a failed timeline row like any other send error.
 * Never throws — all outcomes land on the row. */
export async function send(payload: {
  name: string;
  size: number;
  read: () => Promise<ArrayBuffer>;
}): Promise<void> {
  const s = useStore.getState();
  const feed = s.channel;
  if (!s.identity || !feed) return;
  const id = newId();
  s.appendTimeline({
    id,
    kind: "send",
    name: payload.name,
    bytes: payload.size,
    at: Date.now(),
    status: "in_flight",
    progress: 0,
  });
  const abort = new AbortController();
  s.beginSend(abort);
  try {
    const data = await payload.read();
    const result = await runSend({
      feed,
      identity: s.identity,
      payload: { name: payload.name, data },
      hooks: pinHooks(),
      onProgress: (f) => useStore.getState().patchTimelineEntry(id, { progress: f }),
      onRoster: (roster) => useStore.getState().patchChannel({ members_cache: roster }),
      signal: abort.signal,
    });
    useStore.getState().patchTimelineEntry(id, {
      status: "served",
      progress: 1,
      recipients: result.recipients,
      slot_id: result.slotId,
    });
  } catch (e) {
    const msg = abort.signal.aborted ? "canceled" : friendlyRelayMessage(e);
    useStore.getState().patchTimelineEntry(id, { status: "failed", error: msg });
  } finally {
    useStore.getState().endSend();
  }
}

/** Ambient channel watcher. Caller owns the AbortController (typically a
 * useEffect cleanup). Deliberately does NOT touch the transfer slice — that's
 * reserved for explicit user-driven sends, so the composer stays responsive
 * while the loop runs. */
export async function receive(feed: Feed, signal: AbortSignal): Promise<void> {
  const s = useStore.getState();
  if (!s.identity) return;
  const identity = s.identity;
  const setError = (msg: string | null) => useStore.getState().setChannelError(msg);

  // Phase 0: one signed request to learn whether the relay knows this channel
  // before anything else talks to it. A channel that is gone (deleted, or the
  // relay was reset) answers 401 forever, and every further request would
  // count against this network's address in the relay's throttle, so stop and
  // say so. A 429 means the address is already throttled: wait it out.
  // Anything else (offline, 5xx) falls through; the loops below self-heal.
  const probe = feedContext(feed, identity);
  for (;;) {
    try {
      await probe.client.getMeta(feed.feed_id, probe.authKey, signal);
      setError(null);
    } catch (e) {
      if (signal.aborted) return;
      if (isAuthFailure(e)) {
        setError(
          "the relay no longer has this channel. leave it (devices, below) and join again with its password.",
        );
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

  // Phase 1: rebuild the session timeline from the relay's still-live posts, so a
  // refresh restores history (sent + received) instead of starting blank. Runs
  // once per mount; the live watch below resumes after the newest rebuilt post.
  let resumeFrom = feed.last_seq;
  try {
    const { rows, maxCursor } = await runHistory({ feed, identity, signal });
    if (signal.aborted) return; // StrictMode unmount / re-pair — don't clobber
    useStore.getState().rebuildTimeline(rows);
    resumeFrom = Math.max(feed.last_seq, maxCursor);
    useStore.getState().patchChannel({ last_seq: resumeFrom });
  } catch (e) {
    if (signal.aborted) return;
    // runHistory is best-effort and already swallows relay errors; a throw here
    // is unexpected. Surface it but still fall through to the live watch.
    console.warn("nomnom: history rebuild failed:", friendlyRelayMessage(e));
  }

  // Phase 2: live watch. Identity is pinned for the watch's lifetime: it's this
  // device's own signing key, which only changes via factoryReset — and that
  // aborts the watch (via the signal), so a fresh receive() picks up the new
  // identity.
  try {
    await runReceive({
      feed: { ...feed, last_seq: resumeFrom },
      identity,
      hooks: pinHooks(),
      onFile: (f) => {
        // Re-resolve auto_save each time — it may have flipped mid-watch.
        const autoSave = useStore.getState().channel?.auto_save ?? false;
        const id = newId();
        if (autoSave) {
          downloadBlob(f.name, f.body);
          useStore.getState().appendTimeline({
            id,
            kind: "receive",
            name: f.name,
            bytes: f.bytes,
            at: Date.now(),
            peerName: f.peerName,
            status: "saved",
            body: f.body,
            slot_id: f.slot_id,
          });
        } else {
          useStore.getState().appendTimeline({
            id,
            kind: "receive",
            name: f.name,
            bytes: f.bytes,
            at: Date.now(),
            peerName: f.peerName,
            status: "held",
            body: f.body,
            slot_id: f.slot_id,
          });
        }
      },
      onAdvance: (seq) => useStore.getState().patchChannel({ last_seq: seq }),
      onRoster: (roster) => useStore.getState().patchChannel({ members_cache: roster }),
      onDeleted: (slotId) => useStore.getState().removeTimelineEntryBySlot(slotId),
      signal,
    });
  } catch (e) {
    if (signal.aborted) return;
    if (isAuthFailure(e)) {
      setError(
        "the relay no longer has this channel. leave it (devices, below) and join again with its password.",
      );
      return;
    }
    // The watch loops self-heal on transient errors, so any other rejection
    // means a programmer error — surface it without wedging the UI.
    console.warn("nomnom: receive watch failed:", friendlyRelayMessage(e));
  }
}

/** Save a received file to disk. Live-received rows keep their body in memory,
 * so save is instant. History-rebuilt rows carry only a slot_id (the rebuild
 * doesn't hold every retained file in memory at once); those fetch + decrypt the
 * slot on demand, download it, and attach the body so view / copy / re-save then
 * work without another round-trip. Surfaces a row error if the slot has expired
 * off the relay. Never throws. */
export async function saveHeld(id: string): Promise<void> {
  const s = useStore.getState();
  const row = s.timeline.find((r) => r.id === id);
  if (!row) return;

  // Body already in memory (live receipt, or a previously-saved rebuilt row).
  if (row.body) {
    downloadBlob(row.name, row.body);
    useStore.getState().patchTimelineEntry(id, { status: "saved", error: undefined });
    return;
  }

  // Rebuilt row — lazily fetch + decrypt by slot_id.
  const feed = s.channel;
  if (!row.slot_id || !s.identity || !feed) return;
  try {
    const ctx = feedContext(feed, s.identity);
    const raw = await ctx.client.getSlot(feed.feed_id, ctx.authKey, row.slot_id);
    if (raw === null) throw new Error("this file is no longer on the relay (expired)");
    const opened = await cryptoClient.feedOpen({
      feedKeyHex: ctx.feedKeyHex,
      feedId: feed.feed_id,
      blob: raw,
    });
    // The user may have discarded the row during the fetch/decrypt — don't
    // download or patch a row that's gone (or was replaced).
    const current = useStore.getState().timeline.find((r) => r.id === id);
    if (!current || current.slot_id !== row.slot_id) return;
    downloadBlob(current.name, opened.body);
    useStore.getState().patchTimelineEntry(id, {
      status: "saved",
      body: opened.body,
      error: undefined,
    });
  } catch (e) {
    useStore.getState().patchTimelineEntry(id, { error: friendlyRelayMessage(e) });
  }
}

/** Discard a received file: remove its row (and bytes) from the timeline.
 * Local only — the post stays on the relay for other devices. */
export function discardHeld(id: string): void {
  useStore.getState().removeTimelineEntry(id);
}

/** Delete a post from the relay for every device. Rows without a slot_id (an
 * in-flight or failed send) are only removed locally. On success — or if the
 * post is already gone — the row disappears; on failure the row stays with an
 * error. Never throws. */
export async function deletePost(id: string): Promise<void> {
  const s = useStore.getState();
  const row = s.timeline.find((r) => r.id === id);
  if (!row) return;
  const feed = s.channel;
  if (!row.slot_id || !s.identity || !feed) {
    useStore.getState().removeTimelineEntry(id);
    return;
  }
  try {
    const ctx = feedContext(feed, s.identity);
    await ctx.client.deleteSlot(feed.feed_id, ctx.authKey, row.slot_id);
    useStore.getState().removeTimelineEntry(id);
  } catch (e) {
    useStore.getState().patchTimelineEntry(id, { error: friendlyRelayMessage(e) });
  }
}

/** Stretch a password into channel keys in the crypto worker. Validates the
 * password first so a too-short one fails instantly, not after the stretch. */
async function deriveKeys(password: string, relayUrl: string) {
  normalizePassword(password);
  return cryptoClient.deriveChannel({ password, relayUrl });
}

/** Create the channel a password names (owner only — needs a configured
 * relay). Throws on failure, including when the channel already exists. */
export async function openChannel(password: string): Promise<Feed> {
  const s = useStore.getState();
  if (!s.identity) throw new Error("no identity");
  if (!s.relay) throw new Error("no relay configured — set one in settings to create a channel.");
  const keys = await deriveKeys(password, s.relay.url);
  const feed = await openFeed({
    identity: s.identity,
    relay: s.relay,
    keys,
    name: CHANNEL_NAME,
  });
  useStore.getState().setChannel(feed);
  return feed;
}

/** The relay a join goes to when the user has not typed one: the configured
 * relay if this device has one, else the built-in default. */
export function defaultJoinRelayUrl(): string {
  return useStore.getState().relay?.url ?? DEFAULT_RELAY_URL;
}

/** Add this device to the channel a password names. Needs nothing else: no
 * relay secret, nothing to paste. */
export async function joinChannel(password: string, relayUrl?: string): Promise<Feed> {
  const s = useStore.getState();
  if (!s.identity) throw new Error("no identity");
  const url = normalizeRelayUrl(relayUrl?.trim() || defaultJoinRelayUrl());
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

/** Leave the channel on this device. */
export async function leaveChannel(): Promise<void> {
  const s = useStore.getState();
  const feed = s.channel;
  if (!feed) return;
  if (s.identity) await leaveFeed(feed, s.identity);
  useStore.getState().leaveChannel();
}
