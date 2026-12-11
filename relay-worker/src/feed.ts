// Per-feed Durable Object: the single owner of everything about one feed.
//
// SQLite (src/feed-schema.ts) holds the post index, the attachment index, the
// device roster and the feed's bookkeeping. R2 holds ciphertext only: post
// bodies and attachment blobs. The object also owns the live connections:
// hibernatable WebSockets for the web client and parked long-polls for the
// CLI. Posts are kept until deleted; nothing expires.
//
// Keeping the two stores in step
// ------------------------------
// SQLite writes are transactional; R2 writes are not, and either side can
// fail between the two. The rules that keep a failure harmless:
//
// 1. Going in, write R2 first and the row second. A crash in between leaves
//    an object no row points at. The retry overwrites it (an id is only
//    "taken" once its row exists), and if no retry comes the sweep removes it.
// 2. Going out, change the row first and queue the object's key in the `gc`
//    table in the same transaction. Deleting from R2 then happens right away
//    and, if that fails, again from the alarm until it succeeds.
// 3. Once a day the alarm lists the feed's R2 prefix and queues every object
//    that no row accounts for and that is older than a day. That catches
//    whatever rules 1 and 2 could not.
//
// So the failure mode is always "an unreferenced object lingers for a while",
// never "a row points at nothing".
//
// Durable Object input gates serialise storage operations but not R2 I/O, so
// two requests can interleave across an `await bucket.put(...)`. `busy` holds
// every post id, blob id and R2 key with I/O in flight; a second writer to
// the same thing is refused before it touches R2.

import { DurableObject } from "cloudflare:workers";
import { BODY_HASH_HEADER } from "./crypto-util";
import { errorResponse, errorText, feedTag, log, parseCount } from "./http";
import { POST_COLS, SCHEMA, createTables, loadFeed } from "./feed-schema";
import {
  DEFAULT_QUOTA_BYTES,
  LIST_LIMIT_DEFAULT,
  LIST_LIMIT_MAX,
  MAX_MEMBER_COUNT,
  ORPHAN_AGE_SEC,
  SWEEP_INTERVAL_SEC,
  TOUCH_THROTTLE_SEC,
  blobKey,
  fail,
  feedPrefix,
  ok,
  postKey,
  type DoResult,
  type MemberCard,
  type MemberRow,
  type PostRow,
  type WsFrame,
} from "./feed-types";
import { Waiters } from "./waiters";

interface FeedEnv {
  BUCKET: R2Bucket;
  // Per-feed ciphertext cap in bytes (wrangler.toml [vars]); a string.
  FEED_QUOTA_BYTES?: string;
}

// R2 bulk delete and list both work in pages of up to 1000 keys.
const R2_PAGE = 1000;
// How soon the alarm retries R2 work that just failed.
const RETRY_SEC = 600;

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
  // True from `create()` until a purge begins. Every entry point answers 404
  // when false and writes nothing, so a request to a never-created or deleted
  // id leaves no storage behind.
  private live = false;
  // A purge has begun and its R2 deletes are not finished (see `purge`).
  private purging = false;
  // Storage was written by a newer Worker; refuse everything (see SCHEMA).
  private newer = false;
  // Storage holds tables from an older schema; `create()` wipes it first.
  private stale = false;

  private feedId = "";
  private authKeyHex = "";
  private createdAt = 0;
  private lastUsedAt = 0;
  // Mirrors of feed.seq and feed.member_seq.
  private seq = 0;
  private memberSeq = 0;
  // Bytes held in R2 (mirrors SUM(size) over posts and blobs), and the
  // declared size of uploads still streaming, so that concurrent uploads
  // cannot jointly overshoot the quota.
  private used = 0;
  private reserved = 0;
  private quota: number;

  private postWaiters = new Waiters();
  private memberWaiters = new Waiters();
  private busy = new Set<string>();

  constructor(ctx: DurableObjectState, env: FeedEnv) {
    super(ctx, env);
    const q = Number.parseInt(env.FEED_QUOTA_BYTES ?? "", 10);
    this.quota = Number.isFinite(q) && q > 0 ? q : DEFAULT_QUOTA_BYTES;

    const loaded = loadFeed(ctx.storage.sql);
    if (loaded.state === "newer") {
      this.newer = true;
      log("feed-schema-newer", { found: loaded.schema, supported: SCHEMA });
    } else if (loaded.state === "stale") {
      this.stale = true;
    } else if (loaded.state === "ok") {
      const row = loaded.row;
      this.feedId = row.feed_id;
      this.authKeyHex = row.auth_key;
      this.createdAt = row.created_at;
      this.lastUsedAt = row.last_used_at;
      this.seq = row.seq;
      this.memberSeq = row.member_seq;
      this.purging = row.purging === 1;
      this.live = !this.purging;
      if (this.live) this.loadUsed();
    }
    // Answer client keepalives at the edge without waking the object.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  private get sql(): SqlStorage {
    return this.ctx.storage.sql;
  }

  // Why a request cannot be served, or null when the feed is live.
  private refusal(): { status: number; error: string } | null {
    if (this.newer) return { status: 503, error: "relay-outdated" };
    if (!this.live) return { status: 404, error: "feed-not-found" };
    return null;
  }

  private loadUsed(): void {
    this.used = this.sql
      .exec<{ n: number }>(
        `SELECT (SELECT COALESCE(SUM(size), 0) FROM posts)
              + (SELECT COALESCE(SUM(size), 0) FROM blobs) AS n`,
      )
      .one().n;
  }

  // Take the next post change number. Call inside the transaction that
  // stamps it on a row, so the counter and the row cannot disagree.
  private bumpSeq(): number {
    this.seq += 1;
    this.sql.exec("UPDATE feed SET seq = ?", this.seq);
    return this.seq;
  }

  private bumpMemberSeq(): number {
    this.memberSeq += 1;
    this.sql.exec("UPDATE feed SET member_seq = ?", this.memberSeq);
    return this.memberSeq;
  }

  // Re-read the counters after a transaction rolled back under the mirrors.
  private resyncCounters(): void {
    const row = this.sql
      .exec<{ seq: number; member_seq: number }>("SELECT seq, member_seq FROM feed")
      .one();
    this.seq = row.seq;
    this.memberSeq = row.member_seq;
    this.loadUsed();
  }

  private postRow(postId: string): PostRow | null {
    const rows = this.sql
      .exec<PostRow>(`SELECT ${POST_COLS} FROM posts WHERE post_id = ?`, postId)
      .toArray();
    return rows.length > 0 ? rows[0] : null;
  }

  private overQuota(extra: number): boolean {
    return this.used + this.reserved + extra > this.quota;
  }

  // Record activity, at most once per TOUCH_THROTTLE_SEC. Informational only
  // (reported by /meta); nothing expires on it.
  private touch(now: number): void {
    if (now - this.lastUsedAt < TOUCH_THROTTLE_SEC) return;
    this.sql.exec("UPDATE feed SET last_used_at = ?", now);
    this.lastUsedAt = now;
  }

  // ---------- feed lifecycle ----------

  async create(
    feedId: string,
    authKeyHex: string,
    card: MemberCard,
    cardJson: string,
  ): Promise<DoResult<{ created_at: number }>> {
    if (this.newer) return fail(503, "relay-outdated");
    if (this.live) return fail(409, "feed-exists");
    if (this.purging) return fail(503, "feed-purging");
    if (this.stale) {
      await this.ctx.storage.deleteAll();
      this.stale = false;
    }
    const now = nowSec();
    this.ctx.storage.transactionSync(() => {
      createTables(this.sql);
      this.sql.exec(
        `INSERT INTO feed (feed_id, auth_key, schema, created_at, last_used_at, member_seq)
         VALUES (?, ?, ?, ?, ?, 1)`,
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
    this.memberSeq = 1;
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
    const no = this.refusal();
    if (no) return fail(no.status, no.error);
    this.touch(nowSec());
    return ok({
      created_at: this.createdAt,
      last_used_at: this.lastUsedAt,
      used: this.used,
      quota: this.quota,
    });
  }

  // DELETE /feeds/:id. The feed is gone for every caller as soon as this
  // returns; the R2 objects follow. The `purging` flag is persisted first, so
  // if deleting from R2 fails (or the object is evicted half way) the alarm
  // carries on, and the feed can never come back to life with rows that point
  // at deleted objects.
  async purge(): Promise<DoResult<null>> {
    const no = this.refusal();
    if (no) return fail(no.status, no.error);
    this.sql.exec("UPDATE feed SET purging = 1");
    this.live = false;
    this.purging = true;
    for (const ws of this.ctx.getWebSockets()) closeQuietly(ws, 1000, "feed-deleted");
    this.postWaiters.wake();
    this.memberWaiters.wake();
    try {
      await this.finishPurge();
    } catch (e) {
      log("purge-deferred", { feed: feedTag(this.feedId), error: errorText(e) });
      await this.ctx.storage.setAlarm(Date.now() + 60_000);
    }
    return ok(null);
  }

  // Delete everything under the feed's R2 prefix (listed, so leaked objects
  // go too), then the object's own storage.
  private async finishPurge(): Promise<void> {
    const prefix = feedPrefix(this.feedId);
    for (;;) {
      const page = await this.env.BUCKET.list({ prefix, limit: R2_PAGE });
      if (page.objects.length === 0) break;
      await this.env.BUCKET.delete(page.objects.map((o) => o.key));
    }
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
    this.purging = false;
  }

  // ---------- members ----------

  async putMember(card: MemberCard, cardJson: string): Promise<DoResult<null>> {
    const no = this.refusal();
    if (no) return fail(no.status, no.error);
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
    // A repeat PUT renames the device; it keeps its original joined_at.
    const cursor = this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        `INSERT INTO members (member_id, card, identity_pubkey, name, joined_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(member_id) DO UPDATE SET
           card = excluded.card,
           identity_pubkey = excluded.identity_pubkey,
           name = excluded.name`,
        card.member_id,
        cardJson,
        card.identity_pubkey,
        card.name,
        now,
      );
      return this.bumpMemberSeq();
    });
    const member = this.sql
      .exec<MemberRow>(
        "SELECT member_id, identity_pubkey, name, joined_at FROM members WHERE member_id = ?",
        card.member_id,
      )
      .one();
    this.broadcast({ type: "member", action: "join", member, cursor });
    this.memberWaiters.wake();
    return ok(null);
  }

  async deleteMember(memberId: string): Promise<DoResult<null>> {
    const no = this.refusal();
    if (no) return fail(no.status, no.error);
    this.touch(nowSec());
    let gone: MemberRow[] = [];
    let cursor = this.memberSeq;
    this.ctx.storage.transactionSync(() => {
      gone = this.sql
        .exec<MemberRow>(
          "DELETE FROM members WHERE member_id = ? RETURNING member_id, identity_pubkey, name, joined_at",
          memberId,
        )
        .toArray();
      if (gone.length > 0) cursor = this.bumpMemberSeq();
    });
    if (gone.length > 0) {
      this.broadcast({ type: "member", action: "leave", member: gone[0], cursor });
      this.memberWaiters.wake();
    }
    return ok(null);
  }

  // The whole roster plus the roster's change cursor. With `wait`, parks
  // until the roster has changed since the caller's cursor.
  async listMembers(
    since: number,
    waitMs: number,
  ): Promise<DoResult<{ members: MemberRow[]; cursor: number }>> {
    const no = this.refusal();
    if (no) return fail(no.status, no.error);
    this.touch(nowSec());
    if (this.memberSeq <= since && waitMs > 0) {
      await this.memberWaiters.wait(waitMs);
      if (!this.live) return fail(404, "feed-not-found");
    }
    const members = this.sql
      .exec<MemberRow>(
        "SELECT member_id, identity_pubkey, name, joined_at FROM members ORDER BY joined_at, member_id",
      )
      .toArray();
    return ok({ members, cursor: this.memberSeq });
  }

  // ---------- posts ----------

  // Rows changed since the caller's cursor, oldest change first, at most
  // `limit` of them; `more` says another page is waiting (ask again with the
  // last row's seq). With `wait`, parks while there is nothing to return.
  async listPosts(
    since: number,
    waitMs: number,
    limit = LIST_LIMIT_DEFAULT,
  ): Promise<DoResult<{ posts: PostRow[]; more: boolean }>> {
    const no = this.refusal();
    if (no) return fail(no.status, no.error);
    this.touch(nowSec());
    const n = Math.min(Math.max(Math.floor(limit) || LIST_LIMIT_DEFAULT, 1), LIST_LIMIT_MAX);
    let rows = this.queryPosts(since, n + 1);
    if (rows.length === 0 && waitMs > 0) {
      await this.postWaiters.wait(waitMs);
      if (!this.live) return fail(404, "feed-not-found");
      rows = this.queryPosts(since, n + 1);
    }
    return ok({ posts: rows.slice(0, n), more: rows.length > n });
  }

  private queryPosts(since: number, limit: number): PostRow[] {
    return this.sql
      .exec<PostRow>(`SELECT ${POST_COLS} FROM posts WHERE seq > ? ORDER BY seq LIMIT ?`, since, limit)
      .toArray();
  }

  // Announce a row's new state to both kinds of listener.
  private published(row: PostRow): void {
    this.broadcast({ type: "post", ...row });
    this.postWaiters.wake();
  }

  // Is there a live row behind this download? The Worker asks before it
  // streams an object straight from R2, so an object the index no longer
  // accounts for (awaiting deletion, or leaked) is never served.
  async readable(postId: string, rev: number, blobId: string | null): Promise<boolean> {
    if (!this.live) return false;
    const row = this.postRow(postId);
    if (blobId === null) return row !== null && !row.deleted && row.rev === rev;
    if (row?.deleted) return false;
    return (
      this.sql
        .exec("SELECT 1 FROM blobs WHERE post_id = ? AND blob_id = ?", postId, blobId)
        .toArray().length > 0
    );
  }

  // DELETE /posts/:pid. The row becomes a tombstone (so other devices hear
  // about it through the cursor); the body and every attachment go.
  async deletePost(postId: string): Promise<DoResult<null>> {
    const no = this.refusal();
    if (no) return fail(no.status, no.error);
    this.touch(nowSec());
    if (this.busy.has(postId)) return fail(409, "post-busy");
    const row = this.postRow(postId);
    if (row === null || row.deleted) return fail(404, "not-found");
    let freed = row.size;
    let tomb!: PostRow;
    this.ctx.storage.transactionSync(() => {
      const keys = [postKey(this.feedId, postId, row.rev)];
      for (const b of this.sql
        .exec<{ blob_id: string; size: number }>(
          "DELETE FROM blobs WHERE post_id = ? RETURNING blob_id, size",
          postId,
        )
        .toArray()) {
        keys.push(blobKey(this.feedId, postId, b.blob_id));
        freed += b.size;
      }
      tomb = { ...row, seq: this.bumpSeq(), size: 0, pinned: 0, deleted: 1 };
      this.sql.exec(
        "UPDATE posts SET seq = ?, size = 0, pinned = 0, deleted = 1 WHERE post_id = ?",
        tomb.seq,
        postId,
      );
      this.queueGc(keys);
    });
    this.used -= freed;
    this.published(tomb);
    await this.drainGc();
    return ok(null);
  }

  // PUT / DELETE /posts/:pid/pin. Idempotent: setting the state a post
  // already has changes nothing and tells nobody.
  async setPinned(postId: string, pinned: boolean): Promise<DoResult<null>> {
    const no = this.refusal();
    if (no) return fail(no.status, no.error);
    this.touch(nowSec());
    const row = this.postRow(postId);
    if (row === null || row.deleted) return fail(404, "not-found");
    const want = pinned ? 1 : 0;
    if (row.pinned === want) return ok(null);
    let next!: PostRow;
    this.ctx.storage.transactionSync(() => {
      next = { ...row, seq: this.bumpSeq(), pinned: want };
      this.sql.exec("UPDATE posts SET seq = ?, pinned = ? WHERE post_id = ?", next.seq, want, postId);
    });
    this.published(next);
    return ok(null);
  }

  // ---------- fetch(): only what cannot cross RPC ----------
  // An upload body is a stream and a WebSocket upgrade is a Response, so those
  // two ride the stub's fetch(). The Worker has already authenticated the
  // request and validated the ids; paths here are internal.

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const no = this.refusal();
    if (no) return errorResponse(no.error, no.status);
    if (req.method === "PUT") {
      let m = url.pathname.match(/^\/posts\/([^/]+)$/);
      if (m) return this.putPost(m[1], req);
      m = url.pathname.match(/^\/posts\/([^/]+)\/rev\/(\d+)$/);
      if (m) return this.putRev(m[1], Number(m[2]), req);
      m = url.pathname.match(/^\/posts\/([^/]+)\/blobs\/([^/]+)$/);
      if (m) return this.putBlob(m[1], m[2], req);
    }
    if (req.method === "GET" && url.pathname === "/ws") return this.openSocket(url);
    return errorResponse("not-found", 404);
  }

  // Stream a request body into R2 under `key`. `ids` are held in `busy`, and
  // the declared length is reserved against the quota, for the duration.
  //
  // R2 checks the body against the SHA-256 the request signed and rejects the
  // write on a mismatch, so what lands is what the client authenticated.
  // Returns the stored size, or the Response to send instead.
  private async store(ids: string[], key: string, req: Request): Promise<number | Response> {
    const sha256 = req.headers.get(BODY_HASH_HEADER) ?? "";
    const len = Number(req.headers.get("Content-Length"));
    if (this.busy.has(key)) return errorResponse("post-busy", 409);
    // A key about to be rewritten must not stay queued for deletion.
    this.sql.exec("DELETE FROM gc WHERE key = ?", key);
    for (const id of [...ids, key]) this.busy.add(id);
    this.reserved += len;
    try {
      const put = await this.env.BUCKET.put(key, req.body, { sha256 });
      if (!this.live) {
        // The feed was deleted while this upload was streaming.
        await this.env.BUCKET.delete(key).catch(() => undefined);
        return errorResponse("feed-not-found", 404);
      }
      return put.size;
    } catch (e) {
      const text = errorText(e);
      // R2 reports a checksum mismatch as a bad-digest error.
      if (/digest|checksum|sha-?256/i.test(text)) {
        return errorResponse("body-hash-mismatch", 400);
      }
      log("r2-put-failed", { feed: feedTag(this.feedId), error: text });
      return errorResponse("storage-unavailable", 502);
    } finally {
      this.reserved -= len;
      for (const id of [...ids, key]) this.busy.delete(id);
    }
  }

  // PUT /posts/:pid: a new post (revision 1).
  private async putPost(postId: string, req: Request): Promise<Response> {
    const now = nowSec();
    this.touch(now);
    // Everything up to the first await is one synchronous block: the guards
    // must run before any R2 I/O (see `busy`). The id is taken once its row
    // exists, and a tombstone keeps it for good. An object with no row (an
    // earlier attempt that died before its row was written) is overwritten.
    if (this.busy.has(postId)) return errorResponse("post-busy", 409);
    if (this.postRow(postId) !== null) return errorResponse("post-exists", 409);
    if (this.overQuota(Number(req.headers.get("Content-Length")))) {
      return errorResponse("quota-exceeded", 507);
    }
    const key = postKey(this.feedId, postId);
    const size = await this.store([postId], key, req);
    if (size instanceof Response) return size;
    let row: PostRow;
    try {
      row = this.ctx.storage.transactionSync(() => {
        const r: PostRow = {
          seq: this.bumpSeq(),
          post_id: postId,
          created_at: now,
          size,
          rev: 1,
          pinned: 0,
          deleted: 0,
        };
        this.sql.exec(
          "INSERT INTO posts (post_id, seq, created_at, size) VALUES (?, ?, ?, ?)",
          postId,
          r.seq,
          now,
          size,
        );
        return r;
      });
    } catch (e) {
      // The object stays; a retry overwrites it and the sweep covers the rest.
      this.resyncCounters();
      log("post-index-failed", { feed: feedTag(this.feedId), error: errorText(e) });
      return errorResponse("post-index-failed", 500);
    }
    this.used += size;
    this.published(row);
    await this.ensureAlarm(SWEEP_INTERVAL_SEC);
    return new Response(null, { status: 204 });
  }

  // PUT /posts/:pid/rev/:n: replace a post's body. `n` must be exactly the
  // current revision + 1, so two devices editing at once cannot silently
  // overwrite each other: the second gets 409 `rev-conflict` and must re-read.
  private async putRev(postId: string, rev: number, req: Request): Promise<Response> {
    this.touch(nowSec());
    if (this.busy.has(postId)) return errorResponse("post-busy", 409);
    const before = this.postRow(postId);
    if (before === null || before.deleted) return errorResponse("not-found", 404);
    if (rev !== before.rev + 1) return errorResponse("rev-conflict", 409);
    if (this.overQuota(Number(req.headers.get("Content-Length")) - before.size)) {
      return errorResponse("quota-exceeded", 507);
    }
    // `busy` keeps delete and other edits of this post out until the row is
    // updated. A leftover from an attempt that died is simply overwritten.
    const size = await this.store([postId], postKey(this.feedId, postId, rev), req);
    if (size instanceof Response) return size;
    let row: PostRow;
    try {
      row = this.ctx.storage.transactionSync(() => {
        const r: PostRow = { ...before, seq: this.bumpSeq(), rev, size };
        this.sql.exec(
          "UPDATE posts SET seq = ?, rev = ?, size = ? WHERE post_id = ?",
          r.seq,
          rev,
          size,
          postId,
        );
        this.queueGc([postKey(this.feedId, postId, before.rev)]);
        return r;
      });
    } catch (e) {
      this.resyncCounters();
      log("post-index-failed", { feed: feedTag(this.feedId), error: errorText(e) });
      return errorResponse("post-index-failed", 500);
    }
    this.used += size - before.size;
    this.published(row);
    await this.drainGc();
    return new Response(null, { status: 204 });
  }

  // PUT /posts/:pid/blobs/:bid: one attachment. Uploaded before the post
  // that names it, so the post never points at something missing; a blob
  // whose post never arrives is collected by the alarm.
  private async putBlob(postId: string, blobId: string, req: Request): Promise<Response> {
    const now = nowSec();
    this.touch(now);
    const id = `${postId}/${blobId}`;
    if (this.postRow(postId)?.deleted) return errorResponse("not-found", 404);
    if (this.busy.has(id)) return errorResponse("post-busy", 409);
    const exists =
      this.sql
        .exec("SELECT 1 FROM blobs WHERE post_id = ? AND blob_id = ?", postId, blobId)
        .toArray().length > 0;
    if (exists) return errorResponse("blob-exists", 409);
    if (this.overQuota(Number(req.headers.get("Content-Length")))) {
      return errorResponse("quota-exceeded", 507);
    }
    const size = await this.store([id], blobKey(this.feedId, postId, blobId), req);
    if (size instanceof Response) return size;
    this.sql.exec(
      "INSERT INTO blobs (post_id, blob_id, size, created_at) VALUES (?, ?, ?, ?)",
      postId,
      blobId,
      size,
      now,
    );
    this.used += size;
    await this.ensureAlarm(SWEEP_INTERVAL_SEC);
    return new Response(null, { status: 204 });
  }

  // GET /ws?since=: replay every change after the cursor, then stay open for
  // live frames.
  private openSocket(url: URL): Response {
    // The Worker already required `Upgrade: websocket`.
    const since = parseCount(url.searchParams.get("since"));
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    // Accept, query and send are one synchronous run, so a change cannot fall
    // between the replay and the live stream: by the time any other event
    // runs, `server` is in getWebSockets() and gets the broadcast.
    this.ctx.acceptWebSocket(server);
    for (const row of this.sql.exec<PostRow>(
      `SELECT ${POST_COLS} FROM posts WHERE seq > ? ORDER BY seq`,
      since,
    )) {
      server.send(JSON.stringify({ type: "post", ...row } satisfies WsFrame));
    }
    this.touch(nowSec());
    return new Response(null, { status: 101, webSocket: client });
  }

  // ---------- Hibernation API ----------

  async webSocketMessage(): Promise<void> {
    // Clients only send "ping", which the edge answers without waking us.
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
    // not survive hibernation. It may include CLOSING sockets, hence the
    // try/catch around send.
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(data);
      } catch {
        // closing / closed
      }
    }
  }

  // ---------- housekeeping ----------

  // Queue R2 keys for deletion. Call inside the transaction that stops
  // referring to them.
  private queueGc(keys: string[]): void {
    const now = nowSec();
    for (const key of keys) {
      this.sql.exec("INSERT OR IGNORE INTO gc (key, added_at) VALUES (?, ?)", key, now);
    }
  }

  // Delete queued keys from R2. Never throws: whatever fails stays queued and
  // the alarm tries again.
  private async drainGc(): Promise<void> {
    try {
      for (;;) {
        const keys = this.sql
          .exec<{ key: string }>("SELECT key FROM gc ORDER BY added_at LIMIT ?", R2_PAGE)
          .toArray()
          .map((r) => r.key)
          .filter((k) => !this.busy.has(k));
        if (keys.length === 0) return;
        for (const k of keys) this.busy.add(k);
        try {
          await this.env.BUCKET.delete(keys);
        } finally {
          for (const k of keys) this.busy.delete(k);
        }
        if (!this.live) return;
        for (const k of keys) this.sql.exec("DELETE FROM gc WHERE key = ?", k);
      }
    } catch (e) {
      log("gc-deferred", { feed: feedTag(this.feedId), error: errorText(e) });
      await this.ensureAlarm(RETRY_SEC).catch(() => undefined);
    }
  }

  // Make sure the alarm fires within `withinSec`.
  private async ensureAlarm(withinSec: number): Promise<void> {
    const want = Date.now() + withinSec * 1000;
    const have = await this.ctx.storage.getAlarm();
    if (have === null || have > want) await this.ctx.storage.setAlarm(want);
  }

  // Housekeeping, at most daily while the feed holds anything:
  //   1. finish a purge that could not complete;
  //   2. drop attachments whose post never arrived;
  //   3. queue R2 objects that no row accounts for;
  //   4. delete everything queued.
  async alarm(): Promise<void> {
    if (this.purging) {
      try {
        await this.finishPurge();
      } catch (e) {
        log("purge-deferred", { feed: feedTag(this.feedId), error: errorText(e) });
        await this.ctx.storage.setAlarm(Date.now() + RETRY_SEC * 1000);
      }
      return;
    }
    if (!this.live) return;
    this.collectOrphanBlobs();
    try {
      await this.sweep();
    } catch (e) {
      log("sweep-failed", { feed: feedTag(this.feedId), error: errorText(e) });
    }
    await this.drainGc();
    if (!this.live) return;
    const holds = this.sql
      .exec<{ n: number }>(
        `SELECT (SELECT COUNT(*) FROM posts WHERE deleted = 0)
              + (SELECT COUNT(*) FROM blobs) + (SELECT COUNT(*) FROM gc) AS n`,
      )
      .one().n;
    if (holds > 0) await this.ensureAlarm(SWEEP_INTERVAL_SEC);
  }

  // Attachment rows that belong to no live post and are older than a day: an
  // upload whose post never arrived.
  private collectOrphanBlobs(): void {
    const cutoff = nowSec() - ORPHAN_AGE_SEC;
    this.ctx.storage.transactionSync(() => {
      const orphans = this.sql
        .exec<{ post_id: string; blob_id: string; size: number }>(
          `SELECT b.post_id, b.blob_id, b.size FROM blobs b
           LEFT JOIN posts p ON p.post_id = b.post_id AND p.deleted = 0
           WHERE p.post_id IS NULL AND b.created_at <= ?`,
          cutoff,
        )
        .toArray()
        .filter((b) => !this.busy.has(`${b.post_id}/${b.blob_id}`));
      for (const b of orphans) {
        this.sql.exec("DELETE FROM blobs WHERE post_id = ? AND blob_id = ?", b.post_id, b.blob_id);
        this.used -= b.size;
      }
      this.queueGc(orphans.map((b) => blobKey(this.feedId, b.post_id, b.blob_id)));
    });
  }

  // List the feed's R2 prefix and queue every object that no row accounts for
  // and that has been there longer than a day (younger ones may be an upload
  // whose row is about to be written).
  private async sweep(): Promise<void> {
    const expected = new Set<string>();
    for (const r of this.sql.exec<{ post_id: string; rev: number }>(
      "SELECT post_id, rev FROM posts WHERE deleted = 0",
    )) {
      expected.add(postKey(this.feedId, r.post_id, r.rev));
    }
    for (const b of this.sql.exec<{ post_id: string; blob_id: string }>(
      "SELECT post_id, blob_id FROM blobs",
    )) {
      expected.add(blobKey(this.feedId, b.post_id, b.blob_id));
    }
    const cutoff = Date.now() - ORPHAN_AGE_SEC * 1000;
    const stray: string[] = [];
    let cursor: string | undefined;
    do {
      const page = await this.env.BUCKET.list({
        prefix: feedPrefix(this.feedId),
        limit: R2_PAGE,
        cursor,
      });
      for (const o of page.objects) {
        if (!expected.has(o.key) && !this.busy.has(o.key) && o.uploaded.getTime() <= cutoff) {
          stray.push(o.key);
        }
      }
      cursor = page.truncated ? page.cursor : undefined;
    } while (cursor !== undefined);
    if (!this.live || stray.length === 0) return;
    log("sweep-found", { feed: feedTag(this.feedId), objects: stray.length });
    // Re-check against the index: a row may have appeared while listing.
    this.ctx.storage.transactionSync(() => {
      const live = new Set<string>();
      for (const r of this.sql.exec<{ post_id: string; rev: number }>(
        "SELECT post_id, rev FROM posts WHERE deleted = 0",
      )) {
        live.add(postKey(this.feedId, r.post_id, r.rev));
      }
      for (const b of this.sql.exec<{ post_id: string; blob_id: string }>(
        "SELECT post_id, blob_id FROM blobs",
      )) {
        live.add(blobKey(this.feedId, b.post_id, b.blob_id));
      }
      this.queueGc(stray.filter((k) => !live.has(k)));
    });
  }
}
