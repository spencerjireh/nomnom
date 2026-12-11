// Unit tests for runSync: catching up from a cursor, then staying live on the
// socket. The crypto worker is mocked (Node has no Worker) and the FeedClient
// is stubbed via the `ctx` seam with a push-driven fake `watch`, so tests hand
// it rows and frames directly. Changes are folded into a real MemoryPostStore
// the way actions.ts does, so the tests read the outcome, not the calls.

import { afterEach, describe, expect, it, vi } from "vitest";
import { runSync, type SyncParams } from "../src/orchestration/sync";
import { MemoryPostStore, type PostChanges } from "../src/state/postStore";
import { RelayError } from "../src/relay/errors";
import { WS_RECONNECT_MIN_MS } from "../src/config";
import type { FeedContext } from "../src/orchestration/feed-actions";
import type { FeedClient, FeedFrame, PostRow } from "../src/relay/feed-client";
import type { Post } from "../src/crypto/feeds";
import type { Channel, FeedPost, Member } from "../src/types";

vi.mock("../src/worker/cryptoClient", () => ({
  cryptoClient: { feedOpen: vi.fn() },
}));
import { cryptoClient } from "../src/worker/cryptoClient";
const feedOpen = vi.mocked(cryptoClient.feedOpen);

const SELF_PUB = "cd".repeat(32);
const PEER_PUB = "ab".repeat(32);
const NEW_PUB = "ef".repeat(32);
const FEED_ID = "feedtoken01";

function makeFeed(): Channel {
  return {
    name: "channel",
    feed_id: FEED_ID,
    relay_url: "https://relay.test",
    auth_key: "11".repeat(32),
    feed_key: "22".repeat(32),
    joined_at: 1_700_000_000,
    member_id: "me-member-id",
    members_cache: [
      { member_id: "me-member-id", identity_pubkey: SELF_PUB, name: "me" },
      { member_id: "peer-member-id", identity_pubkey: PEER_PUB, name: "bob" },
    ],
  };
}

const row = (seq: number, post_id: string, over: Partial<PostRow> = {}): PostRow => ({
  seq, post_id, created_at: 100, size: 10, rev: 1, pinned: 0, deleted: 0, ...over,
});
const frame = (seq: number, post_id: string, over: Partial<PostRow> = {}): FeedFrame => ({
  type: "post", ...row(seq, post_id, over),
});

/** What the fake crypto worker "opens": by default a post from bob whose text
 * names its slot and revision; `byPost` overrides per slot, `null` = unreadable. */
function posts(byPost: Record<string, Partial<Post> | null> = {}) {
  feedOpen.mockImplementation(async (req) => {
    const sid = req.expectPostId!;
    const over = byPost[sid];
    if (over === null) throw new Error("feed post authentication failed");
    const rev = req.expectRev ?? 1;
    return {
      sid, rev, smid: "peer-member-id", sik: PEER_PUB, pa: 500, ea: 0,
      text: `${sid} r${rev}`, att: [], ...over,
    };
  });
}

/** A frame source the test pushes into. Each `watch` call gets a fresh
 * generator; `end()` ends the current one (a socket drop). */
function makeFrameSource() {
  let queue: FeedFrame[] = [];
  let wake: (() => void) | null = null;
  let ended = false;
  const opens: number[] = []; // getSince() at each (re)connect
  const ping = () => {
    const w = wake;
    wake = null;
    w?.();
  };
  return {
    opens,
    push(f: FeedFrame) {
      queue.push(f);
      ping();
    },
    end() {
      ended = true;
      ping();
    },
    async *watch(
      _feedId: string,
      _key: Uint8Array,
      opts: { getSince: () => number; signal: AbortSignal },
    ): AsyncGenerator<FeedFrame> {
      opens.push(opts.getSince());
      ended = false;
      queue = [];
      const onAbort = () => ping();
      opts.signal.addEventListener("abort", onAbort, { once: true });
      try {
        while (!opts.signal.aborted && !ended) {
          if (queue.length === 0) {
            await new Promise<void>((r) => (wake = r));
            continue;
          }
          yield queue.shift()!;
        }
      } finally {
        opts.signal.removeEventListener("abort", onAbort);
      }
    },
  };
}

interface Harness {
  ac: AbortController;
  done: Promise<void>;
  source: ReturnType<typeof makeFrameSource>;
  store: MemoryPostStore;
  steps: PostChanges[];
  getPostBody: ReturnType<typeof vi.fn>;
  listPosts: ReturnType<typeof vi.fn>;
  listMembers: ReturnType<typeof vi.fn>;
  onRoster: ReturnType<typeof vi.fn>;
  pinPeer: ReturnType<typeof vi.fn>;
  /** The posts as the device now holds them, by id. */
  held: () => Promise<Record<string, FeedPost>>;
  cursor: () => Promise<number>;
  stop: () => Promise<void>;
}

async function start(opts: {
  backlog?: PostRow[] | Error;
  cached?: FeedPost[];
  cursor?: number;
  getPostBody?: (sid: string, rev: number) => Promise<ArrayBuffer | null>;
} = {}): Promise<Harness> {
  vi.useFakeTimers();
  const feed = makeFeed();
  const source = makeFrameSource();
  const store = new MemoryPostStore();
  const cursor = opts.cursor ?? 0;
  await store.apply(FEED_ID, { put: opts.cached ?? [], cursor });
  const live = new Map<string, FeedPost>((opts.cached ?? []).map((p) => [p.sid, p]));
  const steps: PostChanges[] = [];

  const listMembers = vi.fn(() => Promise.resolve<Member[]>(feed.members_cache));
  const listPosts = vi.fn(() =>
    opts.backlog instanceof Error ? Promise.reject(opts.backlog) : Promise.resolve(opts.backlog ?? []),
  );
  const getPostBody = vi.fn((_f: string, _k: Uint8Array, sid: string, o: { rev?: number }) =>
    (opts.getPostBody ?? (() => Promise.resolve(new ArrayBuffer(8))))(sid, o.rev ?? 1),
  );
  const client = { listMembers, listPosts, getPostBody, watch: source.watch.bind(source) };
  const ctx: FeedContext = {
    feed,
    identity: { name: "me", device_id: "dev", sig_priv: "00", sig_pub: SELF_PUB },
    authKey: new Uint8Array(32),
    feedKeyHex: "00".repeat(32),
    client: client as unknown as FeedClient,
  };
  const onRoster = vi.fn();
  const pinPeer = vi.fn();
  const ac = new AbortController();
  const params: SyncParams = {
    feed,
    identity: ctx.identity,
    hooks: { isPinned: () => false, pinPeer },
    cursor,
    getPost: (sid) => live.get(sid),
    onChanges: async (c) => {
      steps.push(c);
      for (const p of c.put ?? []) live.set(p.sid, p);
      for (const sid of c.remove ?? []) live.delete(sid);
      await store.apply(FEED_ID, c);
    },
    onRoster,
    signal: ac.signal,
    ctx,
  };
  const done = runSync(params);
  done.catch(() => {}); // tests that expect a rejection await it themselves
  await vi.advanceTimersByTimeAsync(0);
  return {
    ac, done, source, store, steps, getPostBody, listPosts, listMembers, onRoster, pinPeer,
    held: async () => Object.fromEntries((await store.load(FEED_ID)).posts.map((p) => [p.sid, p])),
    cursor: async () => (await store.load(FEED_ID)).cursor,
    stop: async () => {
      ac.abort();
      await vi.advanceTimersByTimeAsync(0);
      await done;
    },
  };
}

const tick = () => vi.advanceTimersByTimeAsync(0);

afterEach(() => {
  vi.useRealTimers();
  feedOpen.mockReset();
});

describe("runSync: catching up", () => {
  it("applies the whole backlog as one step and opens the socket after it", async () => {
    posts({ s2: { smid: "me-member-id", sik: SELF_PUB, text: "mine" } });
    const h = await start({ backlog: [row(1, "s1"), row(2, "s2", { pinned: 1 }), row(5, "s3", { rev: 3 })] });

    expect(h.listPosts).toHaveBeenCalledWith(FEED_ID, expect.anything(), expect.objectContaining({ since: 0 }));
    expect(h.steps).toHaveLength(1);
    const held = await h.held();
    expect(Object.keys(held).sort()).toEqual(["s1", "s2", "s3"]);
    expect(held.s1).toMatchObject({ rev: 1, seq: 1, senderName: "bob", text: "s1 r1", pinned: false, pa: 500 });
    expect(held.s2).toMatchObject({ senderName: "me", text: "mine", pinned: true });
    // An edited post is fetched, and must open, at its current revision.
    expect(held.s3).toMatchObject({ rev: 3, seq: 5, text: "s3 r3" });
    expect(h.getPostBody).toHaveBeenCalledWith(FEED_ID, expect.anything(), "s3", expect.objectContaining({ rev: 3 }));
    expect(feedOpen).toHaveBeenCalledWith(expect.objectContaining({ expectPostId: "s3", expectRev: 3 }));
    expect(await h.cursor()).toBe(5);
    expect(h.source.opens).toEqual([5]);
    await h.stop();
  });

  it("starts from the cached cursor and fetches nothing it already holds", async () => {
    const cached: FeedPost = {
      sid: "old", rev: 1, seq: 7, smid: "peer-member-id", sik: PEER_PUB, senderName: "bob",
      pa: 1, ea: 0, text: "cached", att: [], pinned: false,
    };
    posts();
    const h = await start({ cached: [cached], cursor: 7, backlog: [] });
    expect(h.listPosts).toHaveBeenCalledWith(FEED_ID, expect.anything(), expect.objectContaining({ since: 7 }));
    expect(h.getPostBody).not.toHaveBeenCalled();
    expect(h.steps).toEqual([]);
    expect(h.source.opens).toEqual([7]);
    await h.stop();
  });

  it("removes tombstoned posts without fetching them", async () => {
    const cached: FeedPost = {
      sid: "gone", rev: 1, seq: 2, smid: "peer-member-id", sik: PEER_PUB, senderName: "bob",
      pa: 1, ea: 0, text: "bye", att: [], pinned: false,
    };
    posts();
    const h = await start({ cached: [cached], cursor: 2, backlog: [row(9, "gone", { deleted: 1, size: 0 })] });
    expect(h.getPostBody).not.toHaveBeenCalled();
    expect(await h.held()).toEqual({});
    expect(await h.cursor()).toBe(9);
    await h.stop();
  });

  it("a pin change on a post it holds updates the pin without a download", async () => {
    const cached: FeedPost = {
      sid: "s1", rev: 2, seq: 3, smid: "peer-member-id", sik: PEER_PUB, senderName: "bob",
      pa: 1, ea: 5, text: "keep me", att: [], pinned: false,
    };
    posts();
    const h = await start({ cached: [cached], cursor: 3, backlog: [row(4, "s1", { rev: 2, pinned: 1 })] });
    expect(h.getPostBody).not.toHaveBeenCalled();
    expect((await h.held()).s1).toEqual({ ...cached, pinned: true, seq: 4 });
    await h.stop();
  });

  it("skips unreadable and spoofed posts but still moves past them", async () => {
    posts({ bad: null, spoof: { sik: NEW_PUB }, selfspoof: { smid: "me-member-id", sik: NEW_PUB } });
    const h = await start({ backlog: [row(1, "bad"), row(2, "spoof"), row(3, "selfspoof"), row(4, "ok")] });
    expect(Object.keys(await h.held())).toEqual(["ok"]);
    expect(await h.cursor()).toBe(4);
    await h.stop();
  });

  it("stops the step at a post that failed to download; the socket replays from there", async () => {
    posts();
    const h = await start({
      backlog: [row(1, "s1"), row(2, "s2"), row(3, "s3")],
      getPostBody: (sid) => (sid === "s2" ? Promise.reject(new Error("offline")) : Promise.resolve(new ArrayBuffer(8))),
    });
    // s3 downloaded fine but is not applied ahead of s2.
    expect(Object.keys(await h.held())).toEqual(["s1"]);
    expect(await h.cursor()).toBe(1);
    expect(h.source.opens).toEqual([1]);
    await h.stop();
  });

  it("a failed list is not fatal: the socket replay covers it", async () => {
    posts();
    const h = await start({ backlog: new Error("relay down") });
    expect(h.source.opens).toEqual([0]);
    h.source.push(frame(1, "s1"));
    await tick();
    expect(Object.keys(await h.held())).toEqual(["s1"]);
    await h.stop();
  });

  it("a post that vanished between list and fetch is skipped, not retried", async () => {
    posts();
    const h = await start({ backlog: [row(1, "s1")], getPostBody: () => Promise.resolve(null) });
    expect(await h.held()).toEqual({});
    expect(await h.cursor()).toBe(1);
    await h.stop();
  });
});

describe("runSync: live", () => {
  it("applies a new post, an edit, a pin and a delete as they arrive", async () => {
    posts();
    const h = await start();

    h.source.push(frame(1, "s1"));
    await tick();
    expect((await h.held()).s1).toMatchObject({ rev: 1, text: "s1 r1", pinned: false });

    h.source.push(frame(2, "s1", { rev: 2 }));
    await tick();
    expect((await h.held()).s1).toMatchObject({ rev: 2, seq: 2, text: "s1 r2" });

    h.source.push(frame(3, "s1", { rev: 2, pinned: 1 }));
    await tick();
    expect(h.getPostBody).toHaveBeenCalledTimes(2); // the pin needed no download
    expect((await h.held()).s1).toMatchObject({ rev: 2, seq: 3, pinned: true });

    h.source.push(frame(4, "s1", { rev: 2, deleted: 1, size: 0 }));
    await tick();
    expect(await h.held()).toEqual({});
    expect(await h.cursor()).toBe(4);
    await h.stop();
  });

  it("ignores frames at or below the cursor", async () => {
    posts();
    const h = await start({ cursor: 3 });
    h.source.push(frame(3, "old"));
    h.source.push(frame(2, "older"));
    h.source.push(frame(4, "new"));
    await tick();
    expect(h.getPostBody).toHaveBeenCalledTimes(1);
    expect(Object.keys(await h.held())).toEqual(["new"]);
    await h.stop();
  });

  it("drops the socket on a failed download and reconnects from the old cursor", async () => {
    posts();
    let fail = true;
    const h = await start({
      getPostBody: () => (fail ? Promise.reject(new Error("network down")) : Promise.resolve(new ArrayBuffer(8))),
    });
    expect(h.source.opens).toEqual([0]);

    // Two frames arrive; the first fails. The second must not be applied
    // ahead of it (that would move the cursor past the failed post).
    h.source.push(frame(9, "s1"));
    h.source.push(frame(10, "s2"));
    await tick();
    expect(await h.held()).toEqual({});
    expect(await h.cursor()).toBe(0);

    fail = false;
    await vi.advanceTimersByTimeAsync(WS_RECONNECT_MIN_MS);
    expect(h.source.opens).toEqual([0, 0]);
    h.source.push(frame(9, "s1"));
    h.source.push(frame(10, "s2"));
    await tick();
    expect(Object.keys(await h.held()).sort()).toEqual(["s1", "s2"]);
    expect(await h.cursor()).toBe(10);
    await h.stop();
  });

  it("our own post coming back after we stored it locally just learns its seq", async () => {
    const mine: FeedPost = {
      sid: "mine", rev: 1, seq: 0, smid: "me-member-id", sik: SELF_PUB, senderName: "me",
      pa: 1, ea: 0, text: "hello", att: [], pinned: false,
    };
    posts();
    const h = await start({ cached: [mine] });
    h.source.push(frame(6, "mine"));
    await tick();
    expect(h.getPostBody).not.toHaveBeenCalled();
    expect((await h.held()).mine).toEqual({ ...mine, seq: 6 });
    await h.stop();
  });

  it("names an author it has not met by asking for the roster once", async () => {
    posts({ s1: { smid: "carol-id", sik: NEW_PUB } });
    const h = await start();
    h.listMembers.mockResolvedValueOnce([
      ...makeFeed().members_cache,
      { member_id: "carol-id", identity_pubkey: NEW_PUB, name: "carol" },
    ]);
    h.source.push(frame(1, "s1"));
    await tick();
    expect((await h.held()).s1.senderName).toBe("carol");
    expect(h.listMembers).toHaveBeenCalledTimes(2); // the up-front fetch + this one
    await h.stop();
  });

  it("records an unseen device on join without prompting; leave removes it", async () => {
    const h = await start();
    h.pinPeer.mockClear(); // ignore what the initial roster fetch recorded

    const carol: Member = { member_id: "carol-id", identity_pubkey: NEW_PUB, name: "carol", joined_at: 5 };
    h.source.push({ type: "member", action: "join", member: carol });
    await tick();
    expect(h.pinPeer).toHaveBeenCalledWith(NEW_PUB, "carol");
    expect((h.onRoster.mock.calls.at(-1)![0] as Member[]).map((m) => m.member_id)).toContain("carol-id");

    // A repeat join (a rename) is not recorded a second time.
    h.source.push({ type: "member", action: "join", member: { ...carol, name: "carol2" } });
    await tick();
    expect(h.pinPeer).toHaveBeenCalledTimes(1);

    h.source.push({ type: "member", action: "leave", member: carol });
    await tick();
    expect((h.onRoster.mock.calls.at(-1)![0] as Member[]).map((m) => m.member_id)).not.toContain("carol-id");
    await h.stop();
  });
});

describe("runSync: a channel the relay does not know", () => {
  it("rejects instead of opening the socket and retrying", async () => {
    // Each retry would be a counted failure at the relay.
    vi.useFakeTimers();
    const h = await start();
    await h.stop();

    const feed = makeFeed();
    const source = makeFrameSource();
    const listMembers = vi.fn(() => Promise.reject(new RelayError(401, "unauthorized")));
    const listPosts = vi.fn();
    const ctx: FeedContext = {
      feed,
      identity: { name: "me", device_id: "dev", sig_priv: "00", sig_pub: SELF_PUB },
      authKey: new Uint8Array(32),
      feedKeyHex: "00".repeat(32),
      client: { listMembers, listPosts, watch: source.watch.bind(source) } as unknown as FeedClient,
    };
    await expect(
      runSync({
        feed,
        identity: ctx.identity,
        hooks: { isPinned: () => true, pinPeer: vi.fn() },
        cursor: 0,
        getPost: () => undefined,
        onChanges: vi.fn(),
        signal: new AbortController().signal,
        ctx,
      }),
    ).rejects.toMatchObject({ status: 401, reason: "unauthorized" });
    expect(listPosts).not.toHaveBeenCalled();
    expect(source.opens).toEqual([]);
  });

  it("a 401 on the catch-up list also stops for good", async () => {
    const h = await start({ backlog: new RelayError(401, "unauthorized") });
    await expect(h.done).rejects.toMatchObject({ status: 401 });
    expect(h.source.opens).toEqual([]);
  });
});
