// SEND = publish one file into the channel as a post: refresh the roster
// (pinning new devices), seal and upload the file as an attachment blob, then
// seal and PUT the post that names it. Mirrors nomnom.py _feed_post.
//
// The blob goes first on purpose. A post is what other devices are told
// about, so by the time they see it its file is already there; if the upload
// dies in between, the relay discards the orphaned blob after a day.

import { cryptoClient } from "../worker/cryptoClient";
import { feedContext, refreshRoster, type PinHooks } from "./feed-actions";
import { randomToken } from "../util/ids";
import { MAX_PAYLOAD_BYTES } from "../config";
import type { Attachment } from "../crypto/feeds";
import type { Feed, Identity, Member, OnProgress } from "../types";

export interface SendParams {
  feed: Feed;
  identity: Identity;
  payload: { name: string; data: ArrayBuffer; mime?: string };
  hooks: PinHooks;
  onProgress: OnProgress;
  onRoster?: (roster: Member[]) => void;
  signal: AbortSignal;
}

/** Returns the number of other members the post reaches and the relay slot id
 * the post landed in (so the timeline row can be deleted later). */
export async function runSend(p: SendParams): Promise<{ recipients: number; slotId: string }> {
  const byteLength = p.payload.data.byteLength; // capture before the buffer transfers
  if (byteLength === 0) {
    // A transferred/detached ArrayBuffer reads as length 0 on the main thread
    // (so does a genuinely empty file); fail fast with a clear message instead
    // of publishing nothing.
    throw new Error("payload is empty or its buffer was already consumed; re-read the file");
  }
  if (byteLength > MAX_PAYLOAD_BYTES) {
    throw new Error(`payload too large for relay (${byteLength} bytes; limit ${MAX_PAYLOAD_BYTES})`);
  }
  const ctx = feedContext(p.feed, p.identity);
  const feedId = ctx.feed.feed_id;

  p.onProgress(0);
  const roster = await refreshRoster(ctx, p.hooks, p.signal);
  p.onRoster?.(roster);
  const others = roster.filter((m) => m.member_id !== p.feed.member_id);

  // Progress is split into two monotonic sub-ranges: the seal (XOR) pass fills
  // 0..0.9, the uploads fill 0.9..1.
  const SEAL_FRACTION = 0.9;
  const sealed = await cryptoClient.blobSeal(
    { feedKeyHex: ctx.feedKeyHex, data: p.payload.data },
    (_phase, fraction) => p.onProgress(fraction * SEAL_FRACTION),
  );
  p.onProgress(SEAL_FRACTION);

  const slotId = randomToken(12);
  const attachment: Attachment = {
    bid: randomToken(9),
    fn: p.payload.name,
    fs: sealed.fs,
    ch: sealed.ch,
    // The media type is a hint for previews; an absurdly long one is dropped
    // rather than failing the send.
    mime: (p.payload.mime ?? "").length <= 100 ? (p.payload.mime ?? "") : "",
  };
  await ctx.client.putBlob(feedId, ctx.authKey, slotId, attachment.bid, new Uint8Array(sealed.blob), p.signal);
  p.onProgress(0.98);

  const post = await cryptoClient.feedSeal({
    feedKeyHex: ctx.feedKeyHex,
    feedId,
    slotId,
    senderMemberId: ctx.feed.member_id,
    senderSigPrivHex: p.identity.sig_priv,
    senderSigPubHex: p.identity.sig_pub,
    text: "",
    attachments: [attachment],
  });
  await ctx.client.putSlot(feedId, ctx.authKey, slotId, new Uint8Array(post), { signal: p.signal });
  p.onProgress(1);
  return { recipients: others.length, slotId };
}
