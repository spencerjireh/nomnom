// The Feed object's SQLite schema.
//
//   feed    one row: identity, the two change counters, and lifecycle flags
//   members the device roster
//   posts   one row per post, including tombstones for deleted ones
//   blobs   one row per attachment
//   gc      R2 keys waiting to be deleted
//
// `feed.seq` is the post change counter. Every change to a post (create,
// edit, pin, unpin, delete) takes the next value and stamps it on the row in
// the same transaction, so "rows with seq > my cursor" tells a client about
// edits and deletes as well as new posts. A deleted post stays as a tombstone
// (`deleted = 1`, size 0) for that reason.
//
// `feed.member_seq` does the same job for the roster: it moves on every join,
// rename and leave, and is the cursor a members long-poll waits on.

// Bump when a deployed feed's tables would no longer match. There is no
// in-place migration: an object holding an older schema is treated as empty
// (and wiped when a feed is next created under its id), and one holding a
// NEWER schema makes the object refuse every request, so rolling the Worker
// back cannot corrupt data written by a later version.
export const SCHEMA = 3;

export const POST_COLS = "seq, post_id, created_at, size, rev, pinned, deleted";

export type FeedRow = {
  feed_id: string;
  auth_key: string;
  schema: number;
  created_at: number;
  last_used_at: number;
  seq: number;
  member_seq: number;
  purging: number;
};

export function createTables(sql: SqlStorage): void {
  sql.exec(
    `CREATE TABLE feed (
       feed_id TEXT NOT NULL,
       auth_key TEXT NOT NULL,
       schema INTEGER NOT NULL,
       created_at INTEGER NOT NULL,
       last_used_at INTEGER NOT NULL,
       seq INTEGER NOT NULL DEFAULT 0,
       member_seq INTEGER NOT NULL DEFAULT 0,
       purging INTEGER NOT NULL DEFAULT 0
     )`,
  );
  sql.exec(
    `CREATE TABLE members (
       member_id TEXT PRIMARY KEY,
       card TEXT NOT NULL,
       identity_pubkey TEXT NOT NULL,
       name TEXT NOT NULL,
       joined_at INTEGER NOT NULL
     )`,
  );
  sql.exec(
    `CREATE TABLE posts (
       post_id TEXT PRIMARY KEY,
       seq INTEGER NOT NULL UNIQUE,
       created_at INTEGER NOT NULL,
       size INTEGER NOT NULL,
       rev INTEGER NOT NULL DEFAULT 1,
       pinned INTEGER NOT NULL DEFAULT 0,
       deleted INTEGER NOT NULL DEFAULT 0
     )`,
  );
  sql.exec(
    `CREATE TABLE blobs (
       post_id TEXT NOT NULL,
       blob_id TEXT NOT NULL,
       size INTEGER NOT NULL,
       created_at INTEGER NOT NULL,
       PRIMARY KEY (post_id, blob_id)
     )`,
  );
  sql.exec(
    `CREATE TABLE gc (
       key TEXT PRIMARY KEY,
       added_at INTEGER NOT NULL
     )`,
  );
}

// What the object finds in its storage when it wakes.
export type Loaded =
  | { state: "empty" }
  | { state: "stale" } // tables from an older schema: wipe before reuse
  | { state: "newer"; schema: number } // written by a later Worker: refuse
  | { state: "ok"; row: FeedRow };

export function loadFeed(sql: SqlStorage): Loaded {
  const hasTable =
    sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'feed'").toArray()
      .length > 0;
  if (!hasTable) return { state: "empty" };
  let schema: number;
  try {
    schema = sql.exec<{ schema: number }>("SELECT schema FROM feed").one().schema;
  } catch {
    return { state: "stale" };
  }
  if (schema > SCHEMA) return { state: "newer", schema };
  if (schema < SCHEMA) return { state: "stale" };
  const row = sql
    .exec<FeedRow>(
      `SELECT feed_id, auth_key, schema, created_at, last_used_at, seq, member_seq, purging
       FROM feed`,
    )
    .one();
  return { state: "ok", row };
}
