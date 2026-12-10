// Types and constants shared by the Worker (worker.ts) and the per-feed
// Durable Object (feed.ts). Kept separate so neither imports the other's
// implementation.

export const MAX_MEMBER_CARD_BYTES = 4096;
export const MAX_MEMBER_NAME_LEN = 128;
export const MAX_MEMBER_COUNT = 64; // bound roster size per feed

// `last_used_at` is rewritten at most this often so an active feed costs one
// row write per hour, not one per request.
export const TOUCH_THROTTLE_SEC = 3600;

// A feed holds this much ciphertext (post bodies + attachment blobs) unless
// FEED_QUOTA_BYTES says otherwise. Past it, uploads get 507 `quota-exceeded`.
export const DEFAULT_QUOTA_BYTES = 5 * 1024 * 1024 * 1024;

// An attachment blob whose post never landed (or was deleted under it) is
// collected once it is this old.
export const BLOB_ORPHAN_SEC = 24 * 3600;

// `GET /slots` page size: the default and the most a caller may ask for.
export const LIST_LIMIT_DEFAULT = 500;
export const LIST_LIMIT_MAX = 1000;

// R2 keys. The bucket holds ciphertext only and is never listed. Revision 1 of
// a post keeps the bare key so posts made before revisions existed stay
// readable; `.` cannot occur in a slot id, so the suffix cannot collide.
export function slotKey(feedId: string, slotId: string, rev = 1): string {
  const base = `feeds/${feedId}/slots/${slotId}`;
  return rev === 1 ? base : `${base}.r${rev}`;
}

export function blobKey(feedId: string, slotId: string, blobId: string): string {
  return `feeds/${feedId}/blobs/${slotId}/${blobId}`;
}

// Body of a member card as posted by clients. `card` in the DB is the raw JSON
// the client sent (re-served verbatim on list), the other columns are
// denormalised copies for querying.
export interface MemberCard {
  member_id: string;
  identity_pubkey: string;
  name: string;
}

// Row types are declared as type aliases (not interfaces) so they satisfy the
// `Record<string, SqlStorageValue>` bound on `sql.exec<T>()`.
export type MemberRow = {
  member_id: string;
  identity_pubkey: string;
  name: string;
  joined_at: number;
};

// One row per post, live or deleted. `seq` is the feed's change counter at the
// row's last mutation (create, edit, pin, delete), so "rows with seq > cursor"
// is everything a client has not seen. `pinned` and `deleted` are 0/1.
export type PostRow = {
  seq: number;
  slot_id: string;
  created_at: number;
  size: number;
  rev: number;
  pinned: number;
  deleted: number;
};

// Frames pushed over the /ws socket. All JSON text frames. A `post` frame is
// the row's whole current state; a deleted post arrives as `deleted: 1`.
export type WsFrame =
  | ({ type: "post" } & PostRow)
  | { type: "member"; action: "join" | "leave"; member: MemberRow };

// RPC results cross the DO boundary as plain data. Errors thrown across RPC
// lose their class, so expected failures travel as `{ok:false}` and throws are
// reserved for genuine faults (the Worker maps those to 502).
export type DoResult<T> =
  | { ok: true; value: T }
  | { ok: false; status: number; error: string };

export function ok<T>(value: T): DoResult<T> {
  return { ok: true, value };
}

export function fail<T = never>(status: number, error: string): DoResult<T> {
  return { ok: false, status, error };
}
