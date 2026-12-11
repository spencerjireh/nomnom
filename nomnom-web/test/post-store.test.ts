// The post cache contract, run against both implementations: the in-memory
// one and the IndexedDB one (on fake-indexeddb, a spec-following IndexedDB
// for Node). Plus the wrapper that falls back to memory when IndexedDB fails.

import { beforeEach, describe, expect, it, vi } from "vitest";
import { IDBFactory } from "fake-indexeddb";
import "fake-indexeddb/auto"; // IDBKeyRange and friends as globals
import {
  BLOB_CACHE_MAX_BYTES,
  IdbPostStore,
  MemoryPostStore,
  ResilientPostStore,
  type PostStore,
} from "../src/state/postStore";
import type { FeedPost, OutboxEntry } from "../src/types";

function post(sid: string, over: Partial<FeedPost> = {}): FeedPost {
  return {
    sid, rev: 1, seq: 1, smid: "m", sik: "ab".repeat(32), senderName: "bob",
    pa: 100, ea: 0, text: `text of ${sid}`, att: [], pinned: false, ...over,
  };
}

function queued(id: string, at: number, over: Partial<OutboxEntry> = {}): OutboxEntry {
  return { id, postId: `pid-${id}`, text: `text of ${id}`, files: [], at, tries: 0, ...over };
}

const bytes = (n: number, fill = 7) => new Uint8Array(n).fill(fill).buffer;
const sids = (posts: FeedPost[]) => posts.map((p) => p.sid).sort();

const implementations: Array<[string, () => PostStore]> = [
  ["memory", () => new MemoryPostStore()],
  ["indexeddb", () => new IdbPostStore(new IDBFactory())],
];

for (const [name, make] of implementations) {
  describe(`post store (${name})`, () => {
    let store: PostStore;
    beforeEach(() => {
      store = make();
    });

    it("starts empty with the cursor at zero", async () => {
      expect(await store.load("feed-a")).toEqual({ posts: [], cursor: 0 });
    });

    it("puts, replaces and removes posts, keeping channels apart", async () => {
      await store.apply("feed-a", { put: [post("s1"), post("s2")], cursor: 2 });
      await store.apply("feed-b", { put: [post("s1", { text: "other channel" })], cursor: 9 });
      await store.apply("feed-a", { put: [post("s1", { rev: 2, text: "edited" })], remove: ["s2"], cursor: 4 });

      const a = await store.load("feed-a");
      expect(a.cursor).toBe(4);
      expect(a.posts).toEqual([post("s1", { rev: 2, text: "edited" })]);
      const b = await store.load("feed-b");
      expect(b.cursor).toBe(9);
      expect(b.posts[0].text).toBe("other channel");
    });

    it("keeps a post's attachment list intact", async () => {
      const att = [{ bid: "b1", fn: "写真.png", fs: 3, ch: "aa".repeat(32), mime: "image/png" }];
      await store.apply("feed-a", { put: [post("s1", { att, pinned: true })] });
      expect((await store.load("feed-a")).posts[0]).toMatchObject({ att, pinned: true });
    });

    it("never moves the cursor backwards, and leaves it alone when not given", async () => {
      await store.apply("feed-a", { cursor: 10 });
      await store.apply("feed-a", { cursor: 3 });
      await store.apply("feed-a", { put: [post("s1")] });
      expect((await store.load("feed-a")).cursor).toBe(10);
    });

    it("caches small attachment bytes and drops them with their post", async () => {
      await store.apply("feed-a", { put: [post("s1"), post("s10")] });
      await store.putBlob("feed-a", "s1", "b1", bytes(4));
      await store.putBlob("feed-a", "s1", "b2", bytes(5));
      await store.putBlob("feed-a", "s10", "b1", bytes(6)); // a slot id that s1 is a prefix of
      expect((await store.getBlob("feed-a", "s1", "b1"))!.byteLength).toBe(4);
      expect(await store.getBlob("feed-a", "s1", "nope")).toBeNull();
      expect(await store.getBlob("feed-b", "s1", "b1")).toBeNull();

      await store.apply("feed-a", { remove: ["s1"] });
      expect(await store.getBlob("feed-a", "s1", "b1")).toBeNull();
      expect(await store.getBlob("feed-a", "s1", "b2")).toBeNull();
      expect((await store.getBlob("feed-a", "s10", "b1"))!.byteLength).toBe(6);
    });

    it("does not cache attachments over the size cap", async () => {
      await store.putBlob("feed-a", "s1", "big", bytes(BLOB_CACHE_MAX_BYTES + 1));
      await store.putBlob("feed-a", "s1", "edge", bytes(BLOB_CACHE_MAX_BYTES));
      expect(await store.getBlob("feed-a", "s1", "big")).toBeNull();
      expect((await store.getBlob("feed-a", "s1", "edge"))!.byteLength).toBe(BLOB_CACHE_MAX_BYTES);
    });

    it("clears one channel (posts, cursor, bytes) without touching another", async () => {
      await store.apply("feed-a", { put: [post("s1")], cursor: 5 });
      await store.putBlob("feed-a", "s1", "b1", bytes(4));
      await store.apply("feed-ab", { put: [post("s1")], cursor: 6 }); // id that feed-a is a prefix of
      await store.putBlob("feed-ab", "s1", "b1", bytes(4));

      await store.clear("feed-a");
      expect(await store.load("feed-a")).toEqual({ posts: [], cursor: 0 });
      expect(await store.getBlob("feed-a", "s1", "b1")).toBeNull();
      expect(sids((await store.load("feed-ab")).posts)).toEqual(["s1"]);
      expect((await store.load("feed-ab")).cursor).toBe(6);
      expect(await store.getBlob("feed-ab", "s1", "b1")).not.toBeNull();
    });

    it("keeps the outbox oldest first, per channel, and replaces an entry by id", async () => {
      await store.outboxPut("feed-a", queued("late", 30));
      await store.outboxPut("feed-a", queued("early", 10));
      await store.outboxPut("feed-b", queued("other", 20));
      await store.outboxPut("feed-a", queued("early", 10, { tries: 2 }));
      expect((await store.outboxList("feed-a")).map((e) => [e.id, e.tries])).toEqual([
        ["early", 2],
        ["late", 0],
      ]);
      await store.outboxRemove("feed-a", "early");
      await store.outboxRemove("feed-a", "never existed");
      expect((await store.outboxList("feed-a")).map((e) => e.id)).toEqual(["late"]);
      expect((await store.outboxList("feed-b")).map((e) => e.id)).toEqual(["other"]);
    });

    it("an outbox entry keeps its files", async () => {
      const data = new Blob(["hello"], { type: "text/plain" });
      await store.outboxPut("feed-a", queued("f", 1, { files: [{ name: "a.txt", size: 5, mime: "text/plain", data }] }));
      const [entry] = await store.outboxList("feed-a");
      expect(entry.files[0]).toMatchObject({ name: "a.txt", size: 5, mime: "text/plain" });
      expect(await entry.files[0].data.text()).toBe("hello");
    });

    it("clearing a channel clears its outbox and no other", async () => {
      await store.outboxPut("feed-a", queued("a", 1));
      await store.outboxPut("feed-ab", queued("b", 1));
      await store.clear("feed-a");
      expect(await store.outboxList("feed-a")).toEqual([]);
      expect((await store.outboxList("feed-ab")).map((e) => e.id)).toEqual(["b"]);
      await store.clear();
      expect(await store.outboxList("feed-ab")).toEqual([]);
    });

    it("clears everything", async () => {
      await store.apply("feed-a", { put: [post("s1")], cursor: 5 });
      await store.apply("feed-b", { put: [post("s2")], cursor: 5 });
      await store.putBlob("feed-b", "s2", "b1", bytes(4));
      await store.clear();
      expect(await store.load("feed-a")).toEqual({ posts: [], cursor: 0 });
      expect(await store.load("feed-b")).toEqual({ posts: [], cursor: 0 });
      expect(await store.getBlob("feed-b", "s2", "b1")).toBeNull();
    });
  });
}

describe("post store (indexeddb) across reloads", () => {
  it("a second store on the same database sees what the first wrote", async () => {
    const factory = new IDBFactory();
    const first = new IdbPostStore(factory);
    await first.apply("feed-a", { put: [post("s1"), post("s2")], cursor: 12 });
    await first.putBlob("feed-a", "s1", "b1", bytes(8, 3));

    const second = new IdbPostStore(factory);
    const { posts, cursor } = await second.load("feed-a");
    expect(sids(posts)).toEqual(["s1", "s2"]);
    expect(cursor).toBe(12);
    expect(new Uint8Array((await second.getBlob("feed-a", "s1", "b1"))!)).toEqual(new Uint8Array(8).fill(3));
  });
});

describe("ResilientPostStore", () => {
  it("falls back to memory when the primary store fails, and stays there", async () => {
    const broken: PostStore = {
      load: vi.fn(async () => {
        throw new Error("indexeddb unavailable");
      }),
      apply: vi.fn(async () => {}),
      getBlob: vi.fn(async () => null),
      putBlob: vi.fn(async () => {}),
      outboxList: vi.fn(async () => []),
      outboxPut: vi.fn(async () => {}),
      outboxRemove: vi.fn(async () => {}),
      clear: vi.fn(async () => {}),
    };
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const store = new ResilientPostStore(broken);

    expect(await store.load("feed-a")).toEqual({ posts: [], cursor: 0 });
    await store.apply("feed-a", { put: [post("s1")], cursor: 3 });
    expect(await store.load("feed-a")).toEqual({ posts: [post("s1")], cursor: 3 });
    // After the first failure the primary is not asked again.
    expect(broken.load).toHaveBeenCalledTimes(1);
    expect(broken.apply).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledTimes(1);
    warn.mockRestore();
  });
});
