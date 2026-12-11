// Publishing: create a post (markdown text and/or files), and edit one.
//
// CREATE: each file is sealed and uploaded as an attachment blob under the
// new post's id, then the post that names them is sealed and PUT. Blobs go
// first on purpose: a post is what other devices are told about, so by the
// time they see it its files are there. If an upload dies in between, the
// relay discards the orphaned blobs after a day. Mirrors nomnom.py _feed_post.
//
// The caller may choose the post id up front and send again after a failure
// (`resume`). The relay refuses a second post under one id, and a resumed send
// first asks whether the earlier try got through after all, so a retry never
// publishes the same post twice.
//
// EDIT: the same post sealed again with the revision one higher, the original
// posted-at, and an edited-at. Text only; the attachment list is carried over
// unchanged. The relay refuses it (409 rev-conflict) unless that revision is
// exactly one more than what it holds, so two devices editing at once cannot
// overwrite each other silently.

import { cryptoClient } from "../worker/cryptoClient";
import { feedContext, refreshRoster, type FeedContext, type PinHooks } from "./feed-actions";
import { randomToken } from "../util/ids";
import { MAX_PAYLOAD_BYTES } from "../config";
import { POST_MAX_ATTACHMENTS } from "../crypto/constants";
import type { Attachment } from "../crypto/feeds";
import type { Channel, FeedPost, Identity, Member, OnProgress } from "../types";

/** A file to attach: metadata now, bytes read when its turn comes (so a post
 * with several large files holds one of them in memory at a time). */
export interface PostFile {
  name: string;
  size: number;
  mime?: string;
  read: () => Promise<ArrayBuffer>;
}

export interface PostParams {
  feed: Channel;
  identity: Identity;
  text: string;
  files: PostFile[];
  hooks: PinHooks;
  onProgress: OnProgress;
  onRoster?: (roster: Member[]) => void;
  signal: AbortSignal;
  /** The id to publish under. Omitted: a fresh one. */
  postId?: string;
  /** An earlier send under `postId` may have reached the relay: check first. */
  resume?: boolean;
  /** Test seam. */
  ctx?: FeedContext;
}

/** The media type is a hint for previews; an absurd one is dropped rather
 * than failing the post. */
function cleanMime(mime: string | undefined): string {
  return mime && mime.length <= 100 && /^[\x20-\x7e]*$/.test(mime) ? mime : "";
}

/** Publish a post. Returns it as this device should now hold it (the relay's
 * `seq` for it arrives with the next sync step; until then it is 0). */
export async function runPost(p: PostParams): Promise<FeedPost> {
  if (p.text === "" && p.files.length === 0) throw new Error("nothing to post");
  if (p.files.length > POST_MAX_ATTACHMENTS) {
    throw new Error(`too many attachments (limit ${POST_MAX_ATTACHMENTS})`);
  }
  for (const f of p.files) {
    if (f.size > MAX_PAYLOAD_BYTES) {
      throw new Error(`${f.name} is too large for the relay (limit ${MAX_PAYLOAD_BYTES} bytes)`);
    }
  }
  const ctx = p.ctx ?? feedContext(p.feed, p.identity);
  const feedId = ctx.feed.feed_id;

  p.onProgress(0);
  try {
    // New devices get recorded before anything is published to them. Not
    // worth failing a post over.
    p.onRoster?.(await refreshRoster(ctx, p.hooks, p.signal));
  } catch (e) {
    if (p.signal.aborted) throw e;
  }

  const postId = p.postId ?? randomToken(12);
  if (p.resume) {
    const already = await ctx.client.getPostBody(feedId, ctx.authKey, postId, { signal: p.signal });
    if (already !== null) {
      const post = await cryptoClient.feedOpen({
        feedKeyHex: ctx.feedKeyHex,
        feedId,
        blob: already,
        expectPostId: postId,
        expectRev: 1,
      });
      p.onProgress(1);
      return {
        sid: postId,
        rev: post.rev,
        seq: 0,
        smid: post.smid,
        sik: post.sik,
        senderName: p.identity.name,
        pa: post.pa,
        ea: post.ea,
        text: post.text,
        att: post.att,
        pinned: false,
      };
    }
  }
  const total = p.files.reduce((n, f) => n + f.size, 0) || 1;
  let before = 0;
  const attachments: Attachment[] = [];
  for (const f of p.files) {
    const data = await f.read();
    // A detached buffer reads as empty; so does a file deleted since staging.
    if (data.byteLength !== f.size) {
      throw new Error(`${f.name} changed or could not be read; choose it again`);
    }
    // Each file's share of the bar: 30% sealing, 70% uploading.
    const span = f.size / total;
    const sealed = await cryptoClient.blobSeal(
      { feedKeyHex: ctx.feedKeyHex, data },
      (_phase, fraction) => p.onProgress(0.95 * (before + span * 0.3 * fraction)),
    );
    const att: Attachment = {
      bid: randomToken(9),
      fn: f.name,
      fs: sealed.fs,
      ch: sealed.ch,
      mime: cleanMime(f.mime),
    };
    const sent = before;
    await ctx.client.putBlob(
      feedId,
      ctx.authKey,
      postId,
      att.bid,
      new Uint8Array(sealed.blob),
      p.signal,
      (fraction) => p.onProgress(0.95 * (sent + span * (0.3 + 0.7 * fraction))),
    );
    attachments.push(att);
    before += span;
    p.onProgress(0.95 * before);
  }

  const postedAt = Math.floor(Date.now() / 1000);
  const sealedPost = await cryptoClient.feedSeal({
    feedKeyHex: ctx.feedKeyHex,
    feedId,
    postId,
    senderMemberId: ctx.feed.member_id,
    senderSigPrivHex: p.identity.sig_priv,
    senderSigPubHex: p.identity.sig_pub,
    text: p.text,
    attachments,
    postedAt,
  });
  await ctx.client.putPost(feedId, ctx.authKey, postId, new Uint8Array(sealedPost), { signal: p.signal });
  p.onProgress(1);
  return {
    sid: postId,
    rev: 1,
    seq: 0,
    smid: ctx.feed.member_id,
    sik: p.identity.sig_pub,
    senderName: p.identity.name,
    pa: postedAt,
    ea: 0,
    text: p.text,
    att: attachments,
    pinned: false,
  };
}

export interface EditParams {
  feed: Channel;
  identity: Identity;
  post: FeedPost;
  text: string;
  signal?: AbortSignal;
  /** Test seam. */
  ctx?: FeedContext;
}

/** Replace a post's text. Any device on the channel may edit any post; the
 * new revision is signed by, and attributed to, the device that made it.
 * Throws the relay's 409 `rev-conflict` if another device edited first. */
export async function runEdit(p: EditParams): Promise<FeedPost> {
  if (p.text === "" && p.post.att.length === 0) throw new Error("a post needs text or a file");
  const ctx = p.ctx ?? feedContext(p.feed, p.identity);
  const rev = p.post.rev + 1;
  // Never equal to 0 (which means "not edited"), and never before the post.
  const editedAt = Math.max(Math.floor(Date.now() / 1000), p.post.pa, 1);
  const sealed = await cryptoClient.feedSeal({
    feedKeyHex: ctx.feedKeyHex,
    feedId: ctx.feed.feed_id,
    postId: p.post.sid,
    senderMemberId: ctx.feed.member_id,
    senderSigPrivHex: p.identity.sig_priv,
    senderSigPubHex: p.identity.sig_pub,
    text: p.text,
    attachments: p.post.att,
    rev,
    postedAt: p.post.pa,
    editedAt,
  });
  await ctx.client.putPost(ctx.feed.feed_id, ctx.authKey, p.post.sid, new Uint8Array(sealed), {
    rev,
    signal: p.signal,
  });
  return {
    ...p.post,
    rev,
    ea: editedAt,
    text: p.text,
    smid: ctx.feed.member_id,
    sik: p.identity.sig_pub,
    senderName: p.identity.name,
  };
}
