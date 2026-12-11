// Types and limits shared by the Worker and the Feed object.

export const MAX_MEMBER_CARD_BYTES = 4096;
export const MAX_MEMBER_NAME_LEN = 128;
export const MAX_MEMBER_COUNT = 64;
// `last_used_at` is informational; write it at most this often.
export const TOUCH_THROTTLE_SEC = 3600;
// Per-feed ciphertext cap when FEED_QUOTA_BYTES is unset.
export const DEFAULT_QUOTA_BYTES = 5 * 1024 * 1024 * 1024;
// An attachment whose post has not arrived after this long is collected, and
// an R2 object no row accounts for is swept once it is this old.
export const ORPHAN_AGE_SEC = 24 * 3600;
// How often a feed's housekeeping alarm runs while it holds anything.
export const SWEEP_INTERVAL_SEC = 24 * 3600;
export const LIST_LIMIT_DEFAULT = 500;
export const LIST_LIMIT_MAX = 1000;

// R2 keys. A post's first revision has no suffix; edits add `.r<rev>`.
export function feedPrefix(feedId: string): string {
  return `feeds/${feedId}/`;
}

export function postKey(feedId: string, postId: string, rev = 1): string {
  const base = `${feedPrefix(feedId)}posts/${postId}`;
  return rev === 1 ? base : `${base}.r${rev}`;
}

export function blobKey(feedId: string, postId: string, blobId: string): string {
  return `${feedPrefix(feedId)}blobs/${postId}/${blobId}`;
}

export interface MemberCard {
  member_id: string;
  identity_pubkey: string;
  name: string;
}

export type MemberRow = {
  member_id: string;
  identity_pubkey: string;
  name: string;
  joined_at: number;
};

// One post as the relay knows it: no content, only where it sits in the
// change order and what state it is in.
export type PostRow = {
  seq: number;
  post_id: string;
  created_at: number;
  size: number;
  rev: number;
  pinned: number;
  deleted: number;
};

export type WsFrame =
  | ({ type: "post" } & PostRow)
  | { type: "member"; action: "join" | "leave"; member: MemberRow; cursor: number };

// What a Durable Object method returns for an expected outcome. Thrown errors
// lose their class crossing RPC, so they are reserved for real faults, which
// the Worker reports as 502.
export type DoResult<T> = { ok: true; value: T } | { ok: false; status: number; error: string };

export function ok<T>(value: T): DoResult<T> {
  return { ok: true, value };
}

export function fail<T = never>(status: number, error: string): DoResult<T> {
  return { ok: false, status, error };
}
