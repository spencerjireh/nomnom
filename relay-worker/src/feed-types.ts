// Types and constants shared by the Worker (worker.ts) and the per-feed
// Durable Object (feed.ts). Kept separate so neither imports the other's
// implementation.

export const MAX_MEMBER_CARD_BYTES = 4096;
export const MAX_MEMBER_NAME_LEN = 128;
export const MAX_MEMBER_COUNT = 64; // bound roster size per feed

// `last_used_at` is rewritten at most this often so an active feed costs one
// row write per hour, not one per request.
export const TOUCH_THROTTLE_SEC = 3600;

// R2 key for a post body. Bodies are the only thing in the bucket.
export function slotKey(feedId: string, slotId: string): string {
  return `feeds/${feedId}/slots/${slotId}`;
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

export type PostRow = {
  seq: number;
  slot_id: string;
  created_at: number;
};

// Frames pushed over the /ws socket. All JSON text frames.
export type WsFrame =
  | { type: "post"; seq: number; slot_id: string; created_at: number }
  | { type: "member"; action: "join" | "leave"; member: MemberRow }
  | { type: "deleted"; slot_id: string };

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
