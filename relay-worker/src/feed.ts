// Per-feed Durable Object: the single owner of everything about one feed.
//
// SQLite holds the post index, the attachment index, the member roster, and
// the feed's own bookkeeping. R2 holds ciphertext only (post bodies and
// attachment blobs); nothing ever lists the bucket. The object also owns the
// live connections: hibernatable WebSockets for the web client and awaited
// long-polls for the CLI. Posts are kept until deleted; nothing expires.
//
// Tables (created by `create()`, or brought up to date by `migrate()`):
//   feed    (feed_id, auth_key, schema, created_at, last_used_at, seq)  one row
//   members (member_id PK, card, identity_pubkey, name, joined_at)
//   posts   (slot_id PK, seq UNIQUE, created_at, size, rev, pinned, deleted)
//   blobs   (slot_id, blob_id, size, created_at; PK (slot_id, blob_id))
//
// `feed.seq` is the change counter. Every mutation of a post (create, edit,
// pin, unpin, delete) takes the next value and stamps it on the row, in one
// transaction, so a client that asks for "rows with seq > my cursor" learns
// of edits and deletes as well as new posts. A deleted post stays as a
// tombstone row (`deleted = 1`, size 0) for exactly that reason.
//
// `feed_id` is stored because `ctx.id.name` is undefined inside the object.
// `auth_key` (hex) is what the Worker checks request MACs against; it is a
// password-derived value that cannot decrypt anything.
//
// Ordering rule for anything that touches both stores: write R2 before the
// row on the way in, and change the row before R2 on the way out. A crash in
// between then leaves an unreferenced object (a leak), never a row that
// points at nothing.
//
// Expected failures cross the RPC boundary as `DoResult` (throws lose their
// class over RPC and the Worker maps them to 502).

import { DurableObject } from "cloudflare:workers";
import { errorResponse, MAX_BUDGET_MS, parseSince } from "./http";
import {
  BLOB_ORPHAN_SEC,
  DEFAULT_QUOTA_BYTES,
  LIST_LIMIT_DEFAULT,
  LIST_LIMIT_MAX,
  MAX_MEMBER_COUNT,
  TOUCH_THROTTLE_SEC,
  blobKey,
  fail,
  ok,
  slotKey,
  type DoResult,
  type MemberCard,
  type MemberRow,
  type PostRow,
  type WsFrame,
} from "./feed-types";

interface FeedEnv {
  BUCKET: R2Bucket;
  // Per-feed ciphertext cap in bytes (wrangler.toml [vars]); a string.
  FEED_QUOTA_BYTES?: string;
}

const SCHEMA = 2;
const POST_COLS = "seq, slot_id, created_at, size, rev, pinned, deleted";

interface Waiter {
  resolve: () => void;
  timer: ReturnType<typeof setTimeout>;
}

// R2 bulk delete accepts up to this many keys per call.
const R2_DELETE_BATCH = 1000;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

// `getWebSockets()` can hand back sockets already in CLOSING/CLOSED.
function closeQuietly(ws: WebSocket, code: number, reason: string): void {
  try {
    ws.close(code, reason);
  } catch {
    // already closed
  }
}

export class Feed extends DurableObject<FeedEnv> {
  // True once `create()` has run and until a purge. Every entry point 404s
  // when false and writes nothing, so a stray authed request to a never-minted
  // or already-purged id leaves zero storage behind.
  private live: boolean;
  private feedId = "";
  private authKeyHex = "";
  private createdAt = 0;
  private lastUsedAt = 0;
  // The change counter (mirrors feed.seq) and the bytes held in R2 (mirrors
  // SUM(size) over posts and blobs). `reserved` is the declared size of
  // uploads still streaming, so concurrent uploads cannot jointly overshoot.
  private seq = 0;
  private used = 0;
  private reserved = 0;
  private quota: number;
  // Long-poll waiters. Only meaningful while an RPC is in flight, which blocks
  // hibernation, so losing them on eviction is safe (the caller's RPC rejects
  // and its retry loop reconnects).
  private slotWaiters = new Set<Waiter>();
  private memberWaiters = new Set<Waiter>();
  // Slot ids (and `slot/blob` pairs) with an R2 put or delete in flight. DO
  // input gates serialise storage ops but NOT R2 I/O, so two writes to one id
  // can interleave across `await bucket.put`; the loser must be refused before
  // it touches R2 or its cleanup would delete the winner's object.
  private pendingSlots = new Set<string>();

  constructor(ctx: DurableObjectState, env: FeedEnv) {
    super(ctx, env);
    const q = Number.parseInt(env.FEED_QUOTA_BYTES ?? "", 10);
    this.quota = Number.isFinite(q) && q > 0 ? q : DEFAULT_QUOTA_BYTES;
    // The feed row exists iff `create()` ran, so a "no such table" throw is
    // the not-live signal. A feed left over from the pre-password relay has
    // no auth_key column, throws the same way, and so reads as not live.
    type FeedRow = {
      feed_id: string;
      auth_key: string;
      schema: number;
      created_at: number;
      last_used_at: number;
    };
    let row: FeedRow | null;
    try {
      row = ctx.storage.sql
        .exec<FeedRow>(
          "SELECT feed_id, auth_key, schema, created_at, last_used_at FROM feed",
        )
        .one();
    } catch {
      row = null;
    }
    this.live = row !== null;
    if (row) {
      this.feedId = row.feed_id;
      this.authKeyHex = row.auth_key;
      this.createdAt = row.created_at;
      this.lastUsedAt = row.last_used_at;
      if (row.schema < SCHEMA) this.migrate();
      this.loadCounters();
    }
    // Answer client keepalives at the edge without waking the object.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  private get sql(): SqlStorage {
    return this.ctx.storage.sql;
  }

  private createPostTables(): void {
    this.sql.exec(
      `CREATE TABLE posts (
         slot_id TEXT PRIMARY KEY,
         seq INTEGER NOT NULL UNIQUE,
         created_at INTEGER NOT NULL,
         size INTEGER NOT NULL,
         rev INTEGER NOT NULL DEFAULT 1,
         pinned INTEGER NOT NULL DEFAULT 0,
         deleted INTEGER NOT NULL DEFAULT 0
       )`,
    );
    this.sql.exec(
      `CREATE TABLE blobs (
         slot_id TEXT NOT NULL,
         blob_id TEXT NOT NULL,
         size INTEGER NOT NULL,
         created_at INTEGER NOT NULL,
         PRIMARY KEY (slot_id, blob_id)
       )`,
    );
  }

  // Schema 1 -> 2, in place and in one transaction: `posts` was an
  // append-only (seq AUTOINCREMENT, slot_id, created_at, size). Existing rows
  // keep their seq (clients hold cursors into it) and become revision 1.
  private migrate(): void {
    this.ctx.storage.transactionSync(() => {
      // The counter must start at or above every seq ever handed out, not
      // just the highest surviving one: a client whose cursor sits on a
      // since-deleted top post would otherwise miss the next change.
      let top = this.sql
        .exec<{ n: number }>("SELECT COALESCE(MAX(seq), 0) AS n FROM posts")
        .one().n;
      try {
        const hw = this.sql
          .exec<{ seq: number }>("SELECT seq FROM sqlite_sequence WHERE name = 'posts'")
          .toArray();
        if (hw.length > 0) top = Math.max(top, hw[0].seq);
      } catch {
        // sqlite_sequence not readable here: MAX(seq) it is.
      }
      this.sql.exec("ALTER TABLE posts RENAME TO posts_v1");
      this.createPostTables();
      this.sql.exec(
        `INSERT INTO posts (slot_id, seq, created_at, size)
         SELECT slot_id, seq, created_at, size FROM posts_v1`,
      );
      this.sql.exec("DROP TABLE posts_v1");
      this.sql.exec("ALTER TABLE feed ADD COLUMN seq INTEGER NOT NULL DEFAULT 0");
      this.sql.exec("UPDATE feed SET seq = ?, schema = ?", top, SCHEMA);
    });
  }

  private loadCounters(): void {
    this.seq = this.sql.exec<{ seq: number }>("SELECT seq FROM feed").one().seq;
    this.used = this.sql
      .exec<{ n: number }>(
        `SELECT (SELECT COALESCE(SUM(size), 0) FROM posts)
              + (SELECT COALESCE(SUM(size), 0) FROM blobs) AS n`,
      )
      .one().n;
  }

  // Take the next change number. Call inside the transaction that stamps it
  // on a row, so the counter and the row cannot disagree.
  private bumpSeq(): number {
    this.seq += 1;
    this.sql.exec("UPDATE feed SET seq = ?", this.seq);
    return this.seq;
  }

  private postRow(slotId: string): PostRow | null {
    const rows = this.sql
      .exec<PostRow>(`SELECT ${POST_COLS} FROM posts WHERE slot_id = ?`, slotId)
      .toArray();
    return rows.length > 0 ? rows[0] : null;
  }

  private overQuota(extra: number): boolean {
    return this.used + this.reserved + extra > this.quota;
  }

  // ---------- RPC: feed lifecycle ----------

  async create(
    feedId: string,
    authKeyHex: string,
    card: MemberCard,
    cardJson: string,
  ): Promise<DoResult<{ created_at: number }>> {
    if (this.live) return fail(409, "feed-exists");
    const now = nowSec();
    this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        `CREATE TABLE feed (
           feed_id TEXT NOT NULL,
           auth_key TEXT NOT NULL,
           schema INTEGER NOT NULL DEFAULT 1,
           created_at INTEGER NOT NULL,
           last_used_at INTEGER NOT NULL,
           seq INTEGER NOT NULL DEFAULT 0
         )`,
      );
      this.sql.exec(
        `CREATE TABLE members (
           member_id TEXT PRIMARY KEY,
           card TEXT NOT NULL,
           identity_pubkey TEXT NOT NULL,
           name TEXT NOT NULL,
           joined_at INTEGER NOT NULL
         )`,
      );
      this.createPostTables();
      this.sql.exec(
        "INSERT INTO feed (feed_id, auth_key, schema, created_at, last_used_at) VALUES (?, ?, ?, ?, ?)",
        feedId,
        authKeyHex,
        SCHEMA,
        now,
        now,
      );
      this.sql.exec(
        "INSERT INTO members (member_id, card, identity_pubkey, name, joined_at) VALUES (?, ?, ?, ?, ?)",
        card.member_id,
        cardJson,
        card.identity_pubkey,
        card.name,
        now,
      );
    });
    this.live = true;
    this.feedId = feedId;
    this.authKeyHex = authKeyHex;
    this.createdAt = now;
    this.lastUsedAt = now;
    this.seq = 0;
    this.used = 0;
    return ok({ created_at: now });
  }

  // The key the Worker verifies request MACs against, or null when there is
  // no such feed. Writes nothing, so probing unknown ids leaves no storage.
  async authKey(): Promise<string | null> {
    return this.live ? this.authKeyHex : null;
  }

  async meta(): Promise<
    DoResult<{ created_at: number; last_used_at: number; used: number; quota: number }>
  > {
    if (!this.live) return fail(404, "feed-not-found");
    this.touch(nowSec());
    return ok({
      created_at: this.createdAt,
      last_used_at: this.lastUsedAt,
      used: this.used,
      quota: this.quota,
    });
  }

  // DELETE /feeds/:id — everything goes: rows, blobs, sockets.
  async purge(): Promise<DoResult<null>> {
    if (!this.live) return fail(404, "feed-not-found");
    await this.purgeStorage();
    return ok(null);
  }

  // ---------- RPC: members ----------

  async putMember(card: MemberCard, cardJson: string): Promise<DoResult<null>> {
    if (!this.live) return fail(404, "feed-not-found");
    const now = nowSec();
    this.touch(now);
    // One scan (the roster is at most 64 rows) answers both "is this an
    // update" and "is there room for a new member".
    const { n, known } = this.sql
      .exec<{ n: number; known: number }>(
        "SELECT COUNT(*) AS n, COALESCE(SUM(member_id = ?), 0) AS known FROM members",
        card.member_id,
      )
      .one();
    if (!known && n >= MAX_MEMBER_COUNT) return fail(409, "feed-full");
    // A re-PUT (rename/rekey) overwrites the card and bumps joined_at, which is
    // what wakes a members long-poll and what the `fresh` filter keys on.
    this.sql.exec(
      `INSERT INTO members (member_id, card, identity_pubkey, name, joined_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(member_id) DO UPDATE SET
         card = excluded.card,
         identity_pubkey = excluded.identity_pubkey,
         name = excluded.name,
         joined_at = excluded.joined_at`,
      card.member_id,
      cardJson,
      card.identity_pubkey,
      card.name,
      now,
    );
    this.broadcast({
      type: "member",
      action: "join",
      member: { ...card, joined_at: now },
    });
    this.wake(this.memberWaiters);
    return ok(null);
  }

  async deleteMember(memberId: string): Promise<DoResult<null>> {
    if (!this.live) return fail(404, "feed-not-found");
    this.touch(nowSec());
    const gone = this.sql
      .exec<MemberRow>(
        "DELETE FROM members WHERE member_id = ? RETURNING member_id, identity_pubkey, name, joined_at",
        memberId,
      )
      .toArray();
    if (gone.length > 0) {
      this.broadcast({ type: "member", action: "leave", member: gone[0] });
    }
    return ok(null);
  }

  // `since` is a joined_at timestamp: the response always carries the full
  // roster, `fresh` is only the wake-up hint for a long-poll.
  async listMembers(
    sinceTs: number,
    waitMs: number,
  ): Promise<DoResult<{ members: MemberRow[]; fresh: MemberRow[] }>> {
    const members = await this.longPoll(
      this.memberWaiters,
      waitMs,
      () => this.queryMembers(),
      (rows) => rows.some((m) => m.joined_at > sinceTs),
    );
    if (members === null) return fail(404, "feed-not-found");
    return ok({ members, fresh: members.filter((m) => m.joined_at > sinceTs) });
  }

  private queryMembers(): MemberRow[] {
    return this.sql
      .exec<MemberRow>(
        "SELECT member_id, identity_pubkey, name, joined_at FROM members ORDER BY joined_at, member_id",
      )
      .toArray();
  }

  // ---------- RPC: posts ----------

  // Rows changed since the caller's cursor, oldest change first, at most
  // `limit` of them; `more` says another page is waiting (ask again with the
  // last row's seq). Long-polls when there is nothing to return.
  async listSlots(
    sinceSeq: number,
    waitMs: number,
    limit = LIST_LIMIT_DEFAULT,
  ): Promise<DoResult<{ slots: PostRow[]; more: boolean }>> {
    const n = Math.min(Math.max(Math.floor(limit) || LIST_LIMIT_DEFAULT, 1), LIST_LIMIT_MAX);
    const rows = await this.longPoll(
      this.slotWaiters,
      waitMs,
      () => this.querySlots(sinceSeq, n + 1),
      (r) => r.length > 0,
    );
    if (rows === null) return fail(404, "feed-not-found");
    return ok({ slots: rows.slice(0, n), more: rows.length > n });
  }

  // Shared long-poll shape: query; if nothing satisfies `ready` and the caller
  // will wait, park until a writer wakes the set or the deadline passes, then
  // query once more. A wake always coincides with a committed write, and the
  // deadline path returns whatever is there (the client re-polls). Returns
  // null if the feed is not live (including a purge during the wait).
  private async longPoll<T>(
    set: Set<Waiter>,
    waitMs: number,
    query: () => T[],
    ready: (rows: T[]) => boolean,
  ): Promise<T[] | null> {
    if (!this.live) return null;
    this.touch(nowSec());
    let rows = query();
    if (!ready(rows) && waitMs > 0) {
      await this.waitFor(set, waitMs);
      if (!this.live) return null;
      rows = query();
    }
    return rows;
  }

  private querySlots(sinceSeq: number, limit = -1): PostRow[] {
    return this.sql
      .exec<PostRow>(
        `SELECT ${POST_COLS} FROM posts WHERE seq > ? ORDER BY seq LIMIT ?`,
        sinceSeq,
        limit,
      )
      .toArray();
  }

  // Announce a row's new state to both kinds of listener.
  private published(row: PostRow): void {
    this.broadcast({ type: "post", ...row });
    this.wake(this.slotWaiters);
  }

  // DELETE /slots/:sid. The row becomes a tombstone (so other devices hear
  // about it through the cursor); the body and every attachment go.
  async deletePost(slotId: string): Promise<DoResult<null>> {
    if (!this.live) return fail(404, "feed-not-found");
    this.touch(nowSec());
    if (this.pendingSlots.has(slotId)) return fail(409, "slot-busy");
    const row = this.postRow(slotId);
    if (row === null || row.deleted) return fail(404, "not-found");
    const keys = [this.slotKey(slotId, row.rev)];
    let freed = row.size;
    let tomb!: PostRow;
    this.ctx.storage.transactionSync(() => {
      for (const b of this.sql
        .exec<{ blob_id: string; size: number }>(
          "DELETE FROM blobs WHERE slot_id = ? RETURNING blob_id, size",
          slotId,
        )
        .toArray()) {
        keys.push(blobKey(this.feedId, slotId, b.blob_id));
        freed += b.size;
      }
      tomb = { ...row, seq: this.bumpSeq(), size: 0, pinned: 0, deleted: 1 };
      this.sql.exec(
        "UPDATE posts SET seq = ?, size = 0, pinned = 0, deleted = 1 WHERE slot_id = ?",
        tomb.seq,
        slotId,
      );
    });
    this.used -= freed;
    this.published(tomb);
    // Hold the id while the objects go so nothing else writes under it.
    this.pendingSlots.add(slotId);
    try {
      await this.deleteKeys(keys);
    } finally {
      this.pendingSlots.delete(slotId);
    }
    return ok(null);
  }

  // PUT / DELETE /slots/:sid/pin. Idempotent: setting the state a post
  // already has changes nothing and tells nobody.
  async setPinned(slotId: string, pinned: boolean): Promise<DoResult<null>> {
    if (!this.live) return fail(404, "feed-not-found");
    this.touch(nowSec());
    const row = this.postRow(slotId);
    if (row === null || row.deleted) return fail(404, "not-found");
    const want = pinned ? 1 : 0;
    if (row.pinned === want) return ok(null);
    let next!: PostRow;
    this.ctx.storage.transactionSync(() => {
      next = { ...row, seq: this.bumpSeq(), pinned: want };
      this.sql.exec(
        "UPDATE posts SET seq = ?, pinned = ? WHERE slot_id = ?",
        next.seq,
        want,
        slotId,
      );
    });
    this.published(next);
    return ok(null);
  }

  // Collect attachment blobs that belong to no live post: an upload whose
  // post never arrived, or one that raced a delete. Scheduled by blob uploads.
  async alarm(): Promise<void> {
    if (!this.live) return;
    const orphans = (): { slot_id: string; blob_id: string; size: number; created_at: number }[] =>
      this.sql
        .exec<{ slot_id: string; blob_id: string; size: number; created_at: number }>(
          `SELECT b.slot_id, b.blob_id, b.size, b.created_at FROM blobs b
           LEFT JOIN posts p ON p.slot_id = b.slot_id AND p.deleted = 0
           WHERE p.slot_id IS NULL`,
        )
        .toArray();
    const cutoff = nowSec() - BLOB_ORPHAN_SEC;
    const stale = orphans().filter(
      (b) => b.created_at <= cutoff && !this.pendingSlots.has(`${b.slot_id}/${b.blob_id}`),
    );
    for (const b of stale) {
      this.sql.exec(
        "DELETE FROM blobs WHERE slot_id = ? AND blob_id = ?",
        b.slot_id,
        b.blob_id,
      );
      this.used -= b.size;
    }
    await this.deleteKeys(stale.map((b) => blobKey(this.feedId, b.slot_id, b.blob_id)));
    // Younger orphans are usually a post still on its way; look again later.
    if (orphans().length > 0) {
      await this.ctx.storage.setAlarm(Date.now() + BLOB_ORPHAN_SEC * 1000);
    }
  }

  // ---------- fetch(): only what cannot cross RPC ----------
  // The upload body is a stream and the WebSocket upgrade is a Response, so
  // these two ride the stub's fetch(). The Worker has already authenticated
  // and validated ids; paths here are internal.

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    if (req.method === "PUT") {
      let m = url.pathname.match(/^\/slots\/([^/]+)$/);
      if (m) return this.handlePutSlot(m[1], req);
      m = url.pathname.match(/^\/slots\/([^/]+)\/rev\/(\d+)$/);
      if (m) return this.handlePutRev(m[1], Number(m[2]), req);
      m = url.pathname.match(/^\/slots\/([^/]+)\/blobs\/([^/]+)$/);
      if (m) return this.handlePutBlob(m[1], m[2], req);
    }
    if (req.method === "GET" && url.pathname === "/ws") {
      return this.handleWs(req, url);
    }
    return errorResponse("not-found", 404);
  }

  // Stream one request body into R2 under `key`, holding `pendingId` and a
  // quota reservation for the duration. The Worker validated Content-Length
  // (`rejectBody`) and forwarded the original request, so the length is known
  // (R2 needs it) and the body is present. Returns false when `createOnly`
  // and an object is already there.
  private async store(
    pendingId: string,
    key: string,
    req: Request,
    len: number,
    createOnly: boolean,
  ): Promise<boolean> {
    this.pendingSlots.add(pendingId);
    this.reserved += len;
    try {
      const put = await this.env.BUCKET.put(
        key,
        req.body!,
        createOnly ? { onlyIf: { etagDoesNotMatch: "*" } } : undefined,
      );
      return put !== null;
    } finally {
      this.reserved -= len;
      this.pendingSlots.delete(pendingId);
    }
  }

  // PUT /slots/:sid: a new post (revision 1).
  private async handlePutSlot(slotId: string, req: Request): Promise<Response> {
    if (!this.live) return errorResponse("feed-not-found", 404);
    const now = nowSec();
    this.touch(now);
    // Everything up to the first await is one synchronous block: the guards
    // must run before any R2 I/O (see `pendingSlots`). A tombstone occupies
    // its id for good.
    if (this.pendingSlots.has(slotId) || this.postRow(slotId) !== null) {
      return errorResponse("slot-occupied", 409);
    }
    const len = Number(req.headers.get("Content-Length"));
    if (this.overQuota(len)) return errorResponse("quota-exceeded", 507);
    const key = this.slotKey(slotId);
    if (!(await this.store(slotId, key, req, len, true))) {
      // An object already exists under this key (a previous incarnation's row
      // was lost, or a purge is racing). Do not delete it; refuse the write.
      return errorResponse("slot-occupied", 409);
    }
    let row: PostRow;
    try {
      row = this.ctx.storage.transactionSync(() => {
        const r: PostRow = {
          seq: this.bumpSeq(),
          slot_id: slotId,
          created_at: now,
          size: len,
          rev: 1,
          pinned: 0,
          deleted: 0,
        };
        this.sql.exec(
          "INSERT INTO posts (slot_id, seq, created_at, size) VALUES (?, ?, ?, ?)",
          slotId,
          r.seq,
          now,
          len,
        );
        return r;
      });
    } catch {
      // The transaction rolled the counter's row back; resync the mirror.
      this.loadCounters();
      await this.env.BUCKET.delete(key).catch(() => undefined);
      return errorResponse("post-index-failed", 500);
    }
    this.used += len;
    this.published(row);
    return new Response(null, { status: 204 });
  }

  // PUT /slots/:sid/rev/:n: replace a post's body. `n` must be exactly the
  // current revision + 1, so two devices editing at once cannot silently
  // overwrite each other: the second gets 409 `rev-conflict` and must re-read.
  private async handlePutRev(slotId: string, rev: number, req: Request): Promise<Response> {
    if (!this.live) return errorResponse("feed-not-found", 404);
    this.touch(nowSec());
    if (this.pendingSlots.has(slotId)) return errorResponse("slot-busy", 409);
    const before = this.postRow(slotId);
    if (before === null || before.deleted) return errorResponse("not-found", 404);
    if (rev !== before.rev + 1) return errorResponse("rev-conflict", 409);
    const len = Number(req.headers.get("Content-Length"));
    if (this.overQuota(len - before.size)) return errorResponse("quota-exceeded", 507);
    // Not create-only: a leftover from an attempt that died before its row
    // update is simply overwritten. `pendingSlots` keeps delete and other
    // edits of this post out until the row is updated.
    await this.store(slotId, this.slotKey(slotId, rev), req, len, false);
    let row: PostRow;
    try {
      row = this.ctx.storage.transactionSync(() => {
        const r: PostRow = { ...before, seq: this.bumpSeq(), rev, size: len };
        this.sql.exec(
          "UPDATE posts SET seq = ?, rev = ?, size = ? WHERE slot_id = ?",
          r.seq,
          rev,
          len,
          slotId,
        );
        return r;
      });
    } catch {
      this.loadCounters();
      return errorResponse("post-index-failed", 500);
    }
    this.used += len - before.size;
    this.published(row);
    await this.env.BUCKET.delete(this.slotKey(slotId, before.rev)).catch(() => undefined);
    return new Response(null, { status: 204 });
  }

  // PUT /slots/:sid/blobs/:bid: one attachment. Uploaded before the post
  // that names it, so the post never points at something missing; a blob
  // whose post never arrives is collected by `alarm()`.
  private async handlePutBlob(slotId: string, blobId: string, req: Request): Promise<Response> {
    if (!this.live) return errorResponse("feed-not-found", 404);
    const now = nowSec();
    this.touch(now);
    const pendingId = `${slotId}/${blobId}`;
    if (this.postRow(slotId)?.deleted) return errorResponse("not-found", 404);
    if (
      this.pendingSlots.has(pendingId) ||
      this.sql
        .exec("SELECT 1 FROM blobs WHERE slot_id = ? AND blob_id = ?", slotId, blobId)
        .toArray().length > 0
    ) {
      return errorResponse("blob-exists", 409);
    }
    const len = Number(req.headers.get("Content-Length"));
    if (this.overQuota(len)) return errorResponse("quota-exceeded", 507);
    const key = blobKey(this.feedId, slotId, blobId);
    if (!(await this.store(pendingId, key, req, len, true))) {
      return errorResponse("blob-exists", 409);
    }
    this.sql.exec(
      "INSERT INTO blobs (slot_id, blob_id, size, created_at) VALUES (?, ?, ?, ?)",
      slotId,
      blobId,
      len,
      now,
    );
    this.used += len;
    if ((await this.ctx.storage.getAlarm()) === null) {
      await this.ctx.storage.setAlarm(Date.now() + (BLOB_ORPHAN_SEC + 3600) * 1000);
    }
    return new Response(null, { status: 204 });
  }

  private handleWs(_req: Request, url: URL): Response {
    if (!this.live) return errorResponse("feed-not-found", 404);
    // The Worker already required `Upgrade: websocket`.
    const since = parseSince(url.searchParams.get("since"));
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    // Accept -> query -> send is one synchronous run, so a post landing "during"
    // replay is impossible: by the time any other event runs, `server` is in
    // getWebSockets() and gets the live broadcast.
    this.ctx.acceptWebSocket(server);
    // Accept -> query -> send is one synchronous run.
    for (const p of this.querySlots(since)) {
      server.send(JSON.stringify({ type: "post", ...p } satisfies WsFrame));
    }
    this.touch(nowSec());
    return new Response(null, { status: 101, webSocket: client });
  }

  // ---------- Hibernation API ----------

  async webSocketMessage(): Promise<void> {
    // Clients only send "ping", which the edge auto-answers without waking us.
    // Anything else is ignored.
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    closeQuietly(ws, code, reason);
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    closeQuietly(ws, 1011, "error");
  }

  private broadcast(frame: WsFrame): void {
    const data = JSON.stringify(frame);
    // Always read the live set from the runtime; a cached Set<WebSocket> would
    // not survive hibernation. The set may include CLOSING sockets, hence the
    // try/catch around send.
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(data);
      } catch {
        // closing / closed
      }
    }
  }

  // ---------- helpers ----------

  private slotKey(slotId: string, rev = 1): string {
    return slotKey(this.feedId, slotId, rev);
  }

  // Record activity, at most once per TOUCH_THROTTLE_SEC. Informational only
  // (reported by /meta); nothing expires on it.
  private touch(now: number): void {
    if (now - this.lastUsedAt < TOUCH_THROTTLE_SEC) return;
    this.sql.exec("UPDATE feed SET last_used_at = ?", now);
    this.lastUsedAt = now;
  }

  private waitFor(set: Set<Waiter>, waitMs: number): Promise<void> {
    const ms = Math.min(Math.max(waitMs, 0), MAX_BUDGET_MS);
    return new Promise<void>((resolve) => {
      const w: Waiter = {
        resolve,
        timer: setTimeout(() => {
          set.delete(w);
          resolve();
        }, ms),
      };
      set.add(w);
    });
  }

  private wake(set: Set<Waiter>): void {
    for (const w of set) {
      clearTimeout(w.timer);
      w.resolve();
    }
    set.clear();
  }

  private async deleteKeys(keys: string[]): Promise<void> {
    for (let i = 0; i < keys.length; i += R2_DELETE_BATCH) {
      await this.env.BUCKET.delete(keys.slice(i, i + R2_DELETE_BATCH));
    }
  }

  private async purgeStorage(): Promise<void> {
    const keys = this.sql
      .exec<{ slot_id: string; rev: number }>(
        "SELECT slot_id, rev FROM posts WHERE deleted = 0",
      )
      .toArray()
      .map((r) => this.slotKey(r.slot_id, r.rev));
    for (const b of this.sql
      .exec<{ slot_id: string; blob_id: string }>("SELECT slot_id, blob_id FROM blobs")
      .toArray()) {
      keys.push(blobKey(this.feedId, b.slot_id, b.blob_id));
    }
    for (const ws of this.ctx.getWebSockets()) closeQuietly(ws, 1000, "feed-deleted");
    // Flip before the waiters run so they see a dead feed on re-query.
    this.live = false;
    this.wake(this.slotWaiters);
    this.wake(this.memberWaiters);
    await this.deleteKeys(keys);
    await this.ctx.storage.deleteAll();
    await this.ctx.storage.deleteAlarm();
  }
}
