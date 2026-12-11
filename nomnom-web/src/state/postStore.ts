// The post cache: the feed as this device last saw it, kept in IndexedDB so a
// reload paints at once and only fetches what changed since.
//
// What is stored is decrypted: post text, attachment names, and the bytes of
// small attachments the feed has displayed. That is the same trust model as
// the channel keys in localStorage (anyone who can read this browser profile
// can read the channel), and it is wiped with them on leave and reset.
//
// The read cursor (the highest relay `seq` applied) lives here, next to the
// posts, and both are written in one transaction: a cursor ahead of the posts
// would hide changes for good, and a browser that drops this database must
// also forget the cursor so the next sync starts from zero.

import type { FeedPost, OutboxEntry } from "../types";

/** One step of sync, applied atomically. */
export interface PostChanges {
  put?: FeedPost[];
  /** Slot ids to drop, along with any cached attachment bytes. */
  remove?: string[];
  /** New read cursor. Never moves backwards. */
  cursor?: number;
}

export interface PostStore {
  load(feedId: string): Promise<{ posts: FeedPost[]; cursor: number }>;
  apply(feedId: string, changes: PostChanges): Promise<void>;
  getBlob(feedId: string, sid: string, bid: string): Promise<ArrayBuffer | null>;
  putBlob(feedId: string, sid: string, bid: string, data: ArrayBuffer): Promise<void>;
  /** The outbox: posts written on this device that the relay does not have
   * yet, oldest first. Kept here so they survive a reload and are wiped with
   * everything else. */
  outboxList(feedId: string): Promise<OutboxEntry[]>;
  outboxPut(feedId: string, entry: OutboxEntry): Promise<void>;
  outboxRemove(feedId: string, id: string): Promise<void>;
  /** Forget one channel, or everything. */
  clear(feedId?: string): Promise<void>;
}

/** Attachments up to this size are kept after first use; larger ones are
 * fetched again each time. Bounds what the cache can grow to per post. */
export const BLOB_CACHE_MAX_BYTES = 1024 * 1024;

function oldestFirst(entries: OutboxEntry[]): OutboxEntry[] {
  return entries.sort((a, b) => a.at - b.at || (a.id < b.id ? -1 : 1));
}

// --- in memory (tests, private windows, browsers without IndexedDB) ---

export class MemoryPostStore implements PostStore {
  private posts = new Map<string, Map<string, FeedPost>>();
  private cursors = new Map<string, number>();
  private blobs = new Map<string, ArrayBuffer>();
  private outbox = new Map<string, Map<string, OutboxEntry>>();

  async outboxList(feedId: string) {
    return oldestFirst([...(this.outbox.get(feedId)?.values() ?? [])]);
  }

  async outboxPut(feedId: string, entry: OutboxEntry) {
    let box = this.outbox.get(feedId);
    if (!box) this.outbox.set(feedId, (box = new Map()));
    box.set(entry.id, { ...entry });
  }

  async outboxRemove(feedId: string, id: string) {
    this.outbox.get(feedId)?.delete(id);
  }

  async load(feedId: string) {
    return {
      posts: [...(this.posts.get(feedId)?.values() ?? [])],
      cursor: this.cursors.get(feedId) ?? 0,
    };
  }

  async apply(feedId: string, c: PostChanges) {
    let posts = this.posts.get(feedId);
    if (!posts) this.posts.set(feedId, (posts = new Map()));
    for (const p of c.put ?? []) posts.set(p.sid, p);
    for (const sid of c.remove ?? []) {
      posts.delete(sid);
      for (const k of [...this.blobs.keys()]) {
        if (k.startsWith(`${feedId}\n${sid}\n`)) this.blobs.delete(k);
      }
    }
    if (c.cursor !== undefined) {
      this.cursors.set(feedId, Math.max(c.cursor, this.cursors.get(feedId) ?? 0));
    }
  }

  async getBlob(feedId: string, sid: string, bid: string) {
    return this.blobs.get(`${feedId}\n${sid}\n${bid}`) ?? null;
  }

  async putBlob(feedId: string, sid: string, bid: string, data: ArrayBuffer) {
    if (data.byteLength <= BLOB_CACHE_MAX_BYTES) this.blobs.set(`${feedId}\n${sid}\n${bid}`, data);
  }

  async clear(feedId?: string) {
    if (feedId === undefined) {
      this.posts.clear();
      this.cursors.clear();
      this.blobs.clear();
      this.outbox.clear();
      return;
    }
    this.outbox.delete(feedId);
    this.posts.delete(feedId);
    this.cursors.delete(feedId);
    for (const k of [...this.blobs.keys()]) if (k.startsWith(`${feedId}\n`)) this.blobs.delete(k);
  }
}

// --- IndexedDB ---

const DB_NAME = "nomnom";
const DB_VERSION = 2; // 2 added the outbox
const POSTS = "posts"; // key [feedId, sid] -> FeedPost
const META = "meta"; // key feedId -> { cursor }
const BLOBS = "blobs"; // key [feedId, sid, bid] -> ArrayBuffer
const OUTBOX = "outbox"; // key [feedId, id] -> OutboxEntry

function done(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("indexeddb transaction failed"));
    tx.onabort = () => reject(tx.error ?? new Error("indexeddb transaction aborted"));
  });
}

function result<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("indexeddb request failed"));
  });
}

/** Every key that starts with `prefix` (keys are arrays; `[]` sorts after any
 * string or number, so it closes the range). */
function under(prefix: string[]): IDBKeyRange {
  return IDBKeyRange.bound(prefix, [...prefix, []]);
}

export class IdbPostStore implements PostStore {
  private dbp: Promise<IDBDatabase> | null = null;

  constructor(private readonly factory: IDBFactory = indexedDB) {}

  private db(): Promise<IDBDatabase> {
    if (!this.dbp) {
      this.dbp = new Promise<IDBDatabase>((resolve, reject) => {
        const req = this.factory.open(DB_NAME, DB_VERSION);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(POSTS)) db.createObjectStore(POSTS);
          if (!db.objectStoreNames.contains(META)) db.createObjectStore(META);
          if (!db.objectStoreNames.contains(BLOBS)) db.createObjectStore(BLOBS);
          if (!db.objectStoreNames.contains(OUTBOX)) db.createObjectStore(OUTBOX);
        };
        req.onsuccess = () => {
          // A newer version of the app in another tab wants to upgrade the
          // database: let go of it instead of blocking that tab.
          req.result.onversionchange = () => {
            req.result.close();
            this.dbp = null;
          };
          resolve(req.result);
        };
        req.onerror = () => reject(req.error ?? new Error("indexeddb unavailable"));
        req.onblocked = () => reject(new Error("indexeddb blocked"));
      });
      // A failed open must not poison every later call.
      this.dbp.catch(() => (this.dbp = null));
    }
    return this.dbp;
  }

  async load(feedId: string) {
    const db = await this.db();
    const tx = db.transaction([POSTS, META], "readonly");
    const posts = result(tx.objectStore(POSTS).getAll(under([feedId])) as IDBRequest<FeedPost[]>);
    const meta = result(tx.objectStore(META).get(feedId) as IDBRequest<{ cursor: number } | undefined>);
    await done(tx);
    return { posts: await posts, cursor: (await meta)?.cursor ?? 0 };
  }

  async apply(feedId: string, c: PostChanges) {
    const db = await this.db();
    const tx = db.transaction([POSTS, META, BLOBS], "readwrite");
    const posts = tx.objectStore(POSTS);
    for (const p of c.put ?? []) posts.put(p, [feedId, p.sid]);
    for (const sid of c.remove ?? []) {
      posts.delete([feedId, sid]);
      tx.objectStore(BLOBS).delete(under([feedId, sid]));
    }
    if (c.cursor !== undefined) {
      const meta = tx.objectStore(META);
      const next = c.cursor;
      const get = meta.get(feedId) as IDBRequest<{ cursor: number } | undefined>;
      get.onsuccess = () => {
        if (next > (get.result?.cursor ?? 0)) meta.put({ cursor: next }, feedId);
      };
    }
    await done(tx);
  }

  async getBlob(feedId: string, sid: string, bid: string) {
    const db = await this.db();
    const tx = db.transaction(BLOBS, "readonly");
    const got = await result(tx.objectStore(BLOBS).get([feedId, sid, bid]) as IDBRequest<ArrayBuffer | undefined>);
    return got ?? null;
  }

  async putBlob(feedId: string, sid: string, bid: string, data: ArrayBuffer) {
    if (data.byteLength > BLOB_CACHE_MAX_BYTES) return;
    const db = await this.db();
    const tx = db.transaction(BLOBS, "readwrite");
    tx.objectStore(BLOBS).put(data, [feedId, sid, bid]);
    await done(tx);
  }

  async outboxList(feedId: string) {
    const db = await this.db();
    const tx = db.transaction(OUTBOX, "readonly");
    const all = await result(tx.objectStore(OUTBOX).getAll(under([feedId])) as IDBRequest<OutboxEntry[]>);
    return oldestFirst(all);
  }

  async outboxPut(feedId: string, entry: OutboxEntry) {
    const db = await this.db();
    const tx = db.transaction(OUTBOX, "readwrite");
    tx.objectStore(OUTBOX).put(entry, [feedId, entry.id]);
    await done(tx);
  }

  async outboxRemove(feedId: string, id: string) {
    const db = await this.db();
    const tx = db.transaction(OUTBOX, "readwrite");
    tx.objectStore(OUTBOX).delete([feedId, id]);
    await done(tx);
  }

  async clear(feedId?: string) {
    const db = await this.db();
    const tx = db.transaction([POSTS, META, BLOBS, OUTBOX], "readwrite");
    if (feedId === undefined) {
      tx.objectStore(OUTBOX).clear();
      tx.objectStore(POSTS).clear();
      tx.objectStore(META).clear();
      tx.objectStore(BLOBS).clear();
    } else {
      tx.objectStore(POSTS).delete(under([feedId]));
      tx.objectStore(META).delete(feedId);
      tx.objectStore(BLOBS).delete(under([feedId]));
      tx.objectStore(OUTBOX).delete(under([feedId]));
    }
    await done(tx);
  }
}

/**
 * A store that never fails: it tries IndexedDB and, the first time that
 * throws (private window, storage disabled, quota), carries on in memory for
 * the rest of the session. The cache is an optimisation; losing it costs a
 * re-download, and must never break the feed.
 */
export class ResilientPostStore implements PostStore {
  private fallback: MemoryPostStore | null = null;

  constructor(private readonly primary: PostStore) {}

  private async run<T>(op: (s: PostStore) => Promise<T>): Promise<T> {
    if (this.fallback) return op(this.fallback);
    try {
      return await op(this.primary);
    } catch (e) {
      console.warn("nomnom: post cache unavailable, continuing without it:", e);
      this.fallback = new MemoryPostStore();
      return op(this.fallback);
    }
  }

  load(feedId: string) {
    return this.run((s) => s.load(feedId));
  }
  apply(feedId: string, c: PostChanges) {
    return this.run((s) => s.apply(feedId, c));
  }
  getBlob(feedId: string, sid: string, bid: string) {
    return this.run((s) => s.getBlob(feedId, sid, bid));
  }
  putBlob(feedId: string, sid: string, bid: string, data: ArrayBuffer) {
    return this.run((s) => s.putBlob(feedId, sid, bid, data));
  }
  outboxList(feedId: string) {
    return this.run((s) => s.outboxList(feedId));
  }
  outboxPut(feedId: string, entry: OutboxEntry) {
    return this.run((s) => s.outboxPut(feedId, entry));
  }
  outboxRemove(feedId: string, id: string) {
    return this.run((s) => s.outboxRemove(feedId, id));
  }
  clear(feedId?: string) {
    return this.run((s) => s.clear(feedId));
  }
}

function defaultStore(): PostStore {
  if (typeof indexedDB === "undefined") return new MemoryPostStore();
  return new ResilientPostStore(new IdbPostStore());
}

/** The app's post cache. */
export const postStore: PostStore = defaultStore();
