// Unit tests for runReceive — the receive watch. The crypto worker is mocked
// (Node has no Worker) and the FeedClient is stubbed via the `ctx` test seam
// with a push-driven fake `watch` generator, so tests hand it frames directly.
// The mapping from a post to timeline rows (post-map.ts) is exercised for real.

import { afterEach, describe, expect, it, vi } from "vitest";
import { runReceive, type ReceiveParams } from "../src/orchestration/receive";
import { RelayError } from "../src/relay/errors";
import type { FeedContext } from "../src/orchestration/feed-actions";
import type { FeedClient, FeedFrame, SlotMeta } from "../src/relay/feed-client";
import type { Post } from "../src/crypto/feeds";
import { WS_RECONNECT_MIN_MS } from "../src/config";
import type { Feed, Member, TimelineEntry } from "../src/types";

vi.mock("../src/worker/cryptoClient", () => ({
  cryptoClient: { feedOpen: vi.fn() },
}));
import { cryptoClient } from "../src/worker/cryptoClient";
const feedOpen = vi.mocked(cryptoClient.feedOpen);

const SELF_PUB = "cd".repeat(32);
const PEER_PUB = "ab".repeat(32);
const NEW_PUB = "ef".repeat(32);

function makeFeed(): Feed {
  return {
    name: "channel",
    feed_id: "feedtoken01",
    relay_url: "https://relay.test",
    auth_key: "11".repeat(32),
    feed_key: "22".repeat(32),
    joined_at: 1_700_000_000,
    member_id: "me-member-id",
    members_cache: [
      { member_id: "me-member-id", identity_pubkey: SELF_PUB, name: "me" },
      { member_id: "peer-member-id", identity_pubkey: PEER_PUB, name: "bob" },
    ],
    last_seq: 0,
    auto_save: false,
  };
}

/** A frame source the test pushes into. Each `watch` call gets a fresh
 * generator that drains `push`ed frames, then hangs until `end()` (which ends
 * the current generator — simulating a socket drop) or the signal aborts. */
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

function makeStub(opts: { getSlot?: (slotId: string) => Promise<ArrayBuffer | null> } = {}) {
  const source = makeFrameSource();
  const listMembers = vi.fn(() => Promise.resolve(makeFeed().members_cache));
  const getSlot = vi.fn((_f: string, _k: Uint8Array, slotId: string) =>
    (opts.getSlot ?? (() => Promise.resolve(new ArrayBuffer(8))))(slotId),
  );
  const client = { listMembers, getSlot, watch: source.watch.bind(source) };
  return { client: client as unknown as FeedClient, source, listMembers, getSlot };
}

type Params = ReceiveParams & {
  onPost: ReturnType<typeof vi.fn>;
  onAdvance: ReturnType<typeof vi.fn>;
  onRoster: ReturnType<typeof vi.fn>;
  onDeleted: ReturnType<typeof vi.fn>;
};

function makeParams(
  client: FeedClient,
  signal: AbortSignal,
  hooks: Partial<ReceiveParams["hooks"]> = {},
): Params {
  const feed = makeFeed();
  const ctx: FeedContext = {
    feed,
    identity: { name: "me", device_id: "dev", sig_priv: "00", sig_pub: SELF_PUB },
    authKey: new Uint8Array(32),
    feedKeyHex: "00".repeat(32),
    client,
  };
  return {
    feed,
    identity: ctx.identity,
    hooks: { isPinned: () => true, pinPeer: vi.fn(), ...hooks },
    onPost: vi.fn(),
    onAdvance: vi.fn(),
    onRoster: vi.fn(),
    onDeleted: vi.fn(),
    signal,
    ctx,
  };
}

const FILE_X = { bid: "b1", fn: "x.txt", fs: 3, ch: "aa".repeat(32), mime: "text/plain" };

/** A verified post as the crypto worker would return it. */
function post(over: Partial<Post> = {}): Post {
  return {
    sid: "s1", rev: 1, smid: "peer-member-id", sik: PEER_PUB,
    pa: 100, ea: 0, text: "", att: [FILE_X], ...over,
  };
}

/** Every opened post is from bob, for whichever slot/revision was asked for. */
function bobPost(over: Partial<Post> = {}) {
  feedOpen.mockImplementation(async (req) =>
    post({ sid: req.expectSlotId ?? "s1", rev: req.expectRev ?? 1, ...over }),
  );
}

/** A post frame; the relay sends the whole row. */
function frame(seq: number, slot_id: string, over: Partial<SlotMeta> = {}): FeedFrame {
  return { type: "post", seq, slot_id, created_at: 100, size: 10, rev: 1, pinned: 0, deleted: 0, ...over };
}

afterEach(() => {
  vi.useRealTimers();
  feedOpen.mockReset();
});

describe("runReceive (WebSocket frames)", () => {
  it("refreshes the roster once up front, then relies on member frames", async () => {
    vi.useFakeTimers();
    const { client, listMembers } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    const done = runReceive(p);

    await vi.advanceTimersByTimeAsync(0);
    expect(listMembers).toHaveBeenCalledTimes(1);
    expect(p.onRoster).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(120_000);
    expect(listMembers).toHaveBeenCalledTimes(1); // no polling loop

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await expect(done).resolves.toBe(0);
  });

  it("delivers a post frame with its slot_id and advances the seq cursor", async () => {
    vi.useFakeTimers();
    bobPost();
    const { client, source } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);

    source.push(frame(5, "s1"));
    await vi.advanceTimersByTimeAsync(0);
    expect(p.onPost).toHaveBeenCalledTimes(1);
    expect(p.onPost).toHaveBeenCalledWith([
      expect.objectContaining({
        id: "s1/b1", kind: "receive", status: "held", name: "x.txt", bytes: 3,
        peerName: "bob", slot_id: "s1", att: FILE_X,
      }),
    ]);
    // A new post replaces nothing.
    expect(p.onDeleted).not.toHaveBeenCalled();
    expect(p.onAdvance).toHaveBeenCalledWith(5);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await expect(done).resolves.toBe(1);
  });

  it("skips our own broadcast but advances the cursor", async () => {
    vi.useFakeTimers();
    bobPost({ smid: "me-member-id", sik: SELF_PUB });
    const { client, source } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);

    source.push(frame(7, "s1"));
    await vi.advanceTimersByTimeAsync(0);
    expect(p.onPost).not.toHaveBeenCalled();
    expect(p.onAdvance).toHaveBeenCalledWith(7);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await expect(done).resolves.toBe(0);
  });

  it("dedups frames at or below the cursor", async () => {
    vi.useFakeTimers();
    bobPost();
    const { client, source, getSlot } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    p.feed = { ...p.feed, last_seq: 3 };
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);

    source.push(frame(3, "old"));
    source.push(frame(2, "older"));
    source.push(frame(4, "new"));
    await vi.advanceTimersByTimeAsync(0);
    expect(getSlot).toHaveBeenCalledTimes(1);
    expect(getSlot).toHaveBeenCalledWith("feedtoken01", expect.anything(), "new", expect.anything());
    expect(p.onAdvance).toHaveBeenCalledWith(4);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await done;
  });

  it("drops the socket on a body-fetch failure and reconnects from the old cursor", async () => {
    vi.useFakeTimers();
    bobPost();
    let fail = true;
    const { client, source } = makeStub({
      getSlot: () => (fail ? Promise.reject(new Error("network down")) : Promise.resolve(new ArrayBuffer(8))),
    });
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);
    expect(source.opens).toEqual([0]);

    // Two frames arrive; the first fails to fetch. The second must NOT be
    // processed ahead of it (that would advance past the failed post).
    source.push(frame(9, "s1"));
    source.push(frame(10, "s2"));
    await vi.advanceTimersByTimeAsync(0);
    expect(p.onPost).not.toHaveBeenCalled();
    expect(p.onAdvance).not.toHaveBeenCalled();

    // After the reconnect backoff, watch is re-entered with the un-advanced cursor.
    fail = false;
    await vi.advanceTimersByTimeAsync(WS_RECONNECT_MIN_MS);
    expect(source.opens).toEqual([0, 0]);
    source.push(frame(9, "s1"));
    source.push(frame(10, "s2"));
    await vi.advanceTimersByTimeAsync(0);
    expect(p.onPost).toHaveBeenCalledTimes(2);
    expect(p.onAdvance).toHaveBeenLastCalledWith(10);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await expect(done).resolves.toBe(2);
  });

  it("pins an unseen member on join without prompting and updates the roster; leave removes", async () => {
    vi.useFakeTimers();
    const pinPeer = vi.fn();
    const { client, source } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal, { isPinned: () => false, pinPeer });
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);
    pinPeer.mockClear(); // ignore anything the initial refresh did

    const carol: Member = { member_id: "carol-id", identity_pubkey: NEW_PUB, name: "carol", joined_at: 5 };
    source.push({ type: "member", action: "join", member: carol });
    await vi.advanceTimersByTimeAsync(0);
    expect(pinPeer).toHaveBeenCalledTimes(1);
    expect(pinPeer).toHaveBeenCalledWith(NEW_PUB, "carol");
    const rosterAfterJoin = p.onRoster.mock.calls.at(-1)![0] as Member[];
    expect(rosterAfterJoin.map((m) => m.member_id)).toContain("carol-id");

    // A repeat join (rename) is not pinned a second time.
    source.push({ type: "member", action: "join", member: { ...carol, name: "carol2" } });
    await vi.advanceTimersByTimeAsync(0);
    expect(pinPeer).toHaveBeenCalledTimes(1);

    source.push({ type: "member", action: "leave", member: carol });
    await vi.advanceTimersByTimeAsync(0);
    const rosterAfterLeave = p.onRoster.mock.calls.at(-1)![0] as Member[];
    expect(rosterAfterLeave.map((m) => m.member_id)).not.toContain("carol-id");

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await done;
  });

  it("stops for good when the relay does not know the channel", async () => {
    // A roster fetch that 401s must reject the watch instead of opening the
    // socket and retrying: each retry is a counted failure at the relay.
    const { client, source, listMembers } = makeStub();
    listMembers.mockImplementation(() => Promise.reject(new RelayError(401, "unauthorized")));
    const p = makeParams(client, new AbortController().signal);
    await expect(runReceive(p)).rejects.toMatchObject({ status: 401, reason: "unauthorized" });
    expect(source.opens).toEqual([]);
    expect(listMembers).toHaveBeenCalledTimes(1);
  });

  it("a transient roster failure still opens the socket", async () => {
    vi.useFakeTimers();
    const { client, source, listMembers } = makeStub();
    listMembers.mockImplementationOnce(() => Promise.reject(new RelayError(503, "boom")));
    const ac = new AbortController();
    const done = runReceive(makeParams(client, ac.signal));
    await vi.advanceTimersByTimeAsync(0);
    expect(source.opens).toEqual([0]);
    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await done;
  });

  it("a text post becomes a message row that carries its bytes; text plus files is one row each", async () => {
    vi.useFakeTimers();
    bobPost({ text: "hello #tag", att: [FILE_X, { ...FILE_X, bid: "b2", fn: "y.png" }] });
    const { client, source } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);

    source.push(frame(1, "s1"));
    await vi.advanceTimersByTimeAsync(0);
    const rows = p.onPost.mock.calls[0][0] as TimelineEntry[];
    expect(rows.map((r) => [r.id, r.name])).toEqual([
      ["s1", "message.txt"],
      ["s1/b1", "x.txt"],
      ["s1/b2", "y.png"],
    ]);
    expect(new TextDecoder().decode(rows[0].body)).toBe("hello #tag");
    expect(rows[1].body).toBeUndefined(); // files are fetched on save
    expect(rows.every((r) => r.at === 100_000)).toBe(true);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await expect(done).resolves.toBe(1); // one post, however many rows
  });

  it("asks the relay for the frame's revision and insists the post is that slot and revision", async () => {
    vi.useFakeTimers();
    bobPost();
    const { client, source, getSlot } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);

    source.push(frame(8, "s1", { rev: 3 }));
    await vi.advanceTimersByTimeAsync(0);
    expect(getSlot).toHaveBeenCalledWith(
      "feedtoken01", expect.anything(), "s1", expect.objectContaining({ rev: 3 }),
    );
    expect(feedOpen).toHaveBeenCalledWith(
      expect.objectContaining({ expectSlotId: "s1", expectRev: 3 }),
    );

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await done;
  });

  it("an edit drops the old rows and delivers the new; a pin change delivers nothing", async () => {
    vi.useFakeTimers();
    bobPost({ text: "v1", att: [] });
    const { client, source, getSlot } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);

    source.push(frame(1, "s1"));
    await vi.advanceTimersByTimeAsync(0);
    expect(p.onPost).toHaveBeenCalledTimes(1);

    // Pinned: same revision, new seq. Nothing to fetch or show.
    source.push(frame(2, "s1", { pinned: 1 }));
    await vi.advanceTimersByTimeAsync(0);
    expect(getSlot).toHaveBeenCalledTimes(1);
    expect(p.onPost).toHaveBeenCalledTimes(1);
    expect(p.onDeleted).not.toHaveBeenCalled();
    expect(p.onAdvance).toHaveBeenLastCalledWith(2);

    // Edited: revision 2.
    bobPost({ text: "v2", att: [], ea: 200 });
    source.push(frame(3, "s1", { rev: 2 }));
    await vi.advanceTimersByTimeAsync(0);
    expect(p.onDeleted).toHaveBeenCalledWith("s1");
    expect(p.onPost).toHaveBeenCalledTimes(2);
    const rows = p.onPost.mock.calls[1][0] as TimelineEntry[];
    expect(new TextDecoder().decode(rows[0].body)).toBe("v2");
    // The old rows go before the new ones arrive.
    expect(p.onDeleted.mock.invocationCallOrder[0]).toBeLessThan(p.onPost.mock.invocationCallOrder[1]);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await done;
  });

  it("skips posts the history sweep already showed, and shows an edit of our own post as sent", async () => {
    vi.useFakeTimers();
    bobPost({ smid: "me-member-id", sik: SELF_PUB, text: "mine, edited", att: [] });
    const { client, source, getSlot } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    p.seen = new Map([["s1", 1]]);
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);

    source.push(frame(4, "s1", { pinned: 1 }));
    await vi.advanceTimersByTimeAsync(0);
    expect(getSlot).not.toHaveBeenCalled();

    source.push(frame(5, "s1", { rev: 2 }));
    await vi.advanceTimersByTimeAsync(0);
    expect(p.onDeleted).toHaveBeenCalledWith("s1");
    expect(p.onPost).toHaveBeenCalledWith([
      expect.objectContaining({ kind: "send", status: "served", name: "message.txt" }),
    ]);
    expect(p.seen.get("s1")).toBe(2);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await done;
  });

  it("drops a post signed by a key that is not the sender's", async () => {
    vi.useFakeTimers();
    bobPost({ sik: NEW_PUB });
    const { client, source } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);

    source.push(frame(6, "s1"));
    await vi.advanceTimersByTimeAsync(0);
    expect(p.onPost).not.toHaveBeenCalled();
    expect(p.onAdvance).toHaveBeenCalledWith(6);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await done;
  });

  it("a tombstone frame drops the post's rows without fetching anything", async () => {
    vi.useFakeTimers();
    const { client, source, getSlot } = makeStub();
    const ac = new AbortController();
    const p = makeParams(client, ac.signal);
    p.seen = new Map([["gone", 1]]);
    const done = runReceive(p);
    await vi.advanceTimersByTimeAsync(0);

    source.push(frame(9, "gone", { deleted: 1, size: 0 }));
    await vi.advanceTimersByTimeAsync(0);
    expect(p.onDeleted).toHaveBeenCalledWith("gone");
    expect(getSlot).not.toHaveBeenCalled();
    expect(p.onAdvance).toHaveBeenCalledWith(9);
    expect(p.seen.has("gone")).toBe(false);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await done;
  });
});
