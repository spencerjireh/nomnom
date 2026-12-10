// Unit tests for runHistory — the load-time timeline rebuild. The crypto worker
// is mocked (Node has no Worker) and the FeedClient is stubbed via the `ctx` test
// seam, mirroring test/receive.test.ts.

import { afterEach, describe, expect, it, vi } from "vitest";
import { runHistory, type HistoryParams } from "../src/orchestration/history";
import type { FeedContext } from "../src/orchestration/feed-actions";
import type { FeedClient, SlotMeta } from "../src/relay/feed-client";
import type { Feed } from "../src/types";
import type { Post } from "../src/crypto/feeds";

vi.mock("../src/worker/cryptoClient", () => ({
  cryptoClient: { feedOpen: vi.fn() },
}));
import { cryptoClient } from "../src/worker/cryptoClient";
const feedOpen = vi.mocked(cryptoClient.feedOpen);

const SELF_PUB = "cd".repeat(32);
const PEER_PUB = "ab".repeat(32);
const NOW = Math.floor(Date.now() / 1000);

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

interface StubOpts {
  slots: SlotMeta[] | { error: Error };
  getSlot?: (slotId: string) => Promise<ArrayBuffer | null>;
}

function makeStub(opts: StubOpts) {
  const listSlots = vi.fn(() =>
    "error" in opts.slots
      ? Promise.reject((opts.slots as { error: Error }).error)
      : Promise.resolve(opts.slots as SlotMeta[]),
  );
  const listMembers = vi.fn(() => Promise.resolve(makeFeed().members_cache));
  const getSlot = vi.fn((_f: string, _k: Uint8Array, slotId: string) =>
    (opts.getSlot ?? (() => Promise.resolve(new ArrayBuffer(8))))(slotId),
  );
  const client = { listSlots, listMembers, getSlot };
  return { client: client as unknown as FeedClient, listSlots, listMembers, getSlot };
}

function makeParams(client: FeedClient): HistoryParams {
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
    signal: new AbortController().signal,
    ctx,
  };
}

function listSlotsCalledWithSinceZero(client: FeedClient): boolean {
  const calls = (client.listSlots as unknown as ReturnType<typeof vi.fn>).mock.calls;
  return calls.length === 1 && calls[0][2]?.since === 0;
}

afterEach(() => {
  feedOpen.mockReset();
});

const row = (seq: number, slot_id: string, over: Partial<SlotMeta> = {}): SlotMeta => ({
  seq, slot_id, created_at: NOW - 30, size: 10, rev: 1, pinned: 0, deleted: 0, ...over,
});

const file = (fn: string, fs: number) => ({ bid: "b1", fn, fs, ch: "aa".repeat(32), mime: "" });

/** Posts the fake crypto worker "opens", by slot id. */
function posts(bySlot: Record<string, Partial<Post>>) {
  feedOpen.mockImplementation(async (req) => {
    const sid = req.expectSlotId!;
    if (!(sid in bySlot)) throw new Error("bad magic");
    return {
      sid, rev: req.expectRev ?? 1, smid: "peer-member-id", sik: PEER_PUB,
      pa: NOW - 5, ea: 0, text: "", att: [], ...bySlot[sid],
    };
  });
}

describe("runHistory", () => {
  it("rebuilds own posts as sent rows and others as held receives, newest-first", async () => {
    posts({
      s1: { smid: "me-member-id", sik: SELF_PUB, pa: NOW - 20, att: [file("mine.txt", 4)] },
      s2: { pa: NOW - 10, att: [file("theirs.txt", 3)] },
    });
    const { client, getSlot } = makeStub({ slots: [row(1, "s1"), row(2, "s2")] });
    const { rows, maxCursor, revs } = await runHistory(makeParams(client));

    expect(getSlot).toHaveBeenCalledTimes(2);
    expect(listSlotsCalledWithSinceZero(client)).toBe(true);
    // Newest-first: bob's receive, then our send.
    expect(rows.map((r) => ({ kind: r.kind, name: r.name }))).toEqual([
      { kind: "receive", name: "theirs.txt" },
      { kind: "send", name: "mine.txt" },
    ]);
    const recv = rows[0];
    expect(recv.status).toBe("held");
    expect(recv.peerName).toBe("bob");
    expect(recv.bytes).toBe(3);
    // A file row keeps only what the post signed about it; the bytes are
    // fetched on save, so a refresh downloads no attachments.
    expect(recv.body).toBeUndefined();
    expect(recv.att).toEqual(file("theirs.txt", 3));
    expect(recv.slot_id).toBe("s2");
    const sent = rows[1];
    expect(sent.status).toBe("served");
    expect(sent.slot_id).toBe("s1"); // so [delete everywhere] can target it
    expect(maxCursor).toBe(2);
    expect([...revs]).toEqual([["s1", 1], ["s2", 1]]);
  });

  it("orders by when a post was written, not by when it last changed", async () => {
    // "old" was posted first but edited last, so the relay lists it last.
    posts({
      newer: { pa: NOW - 10, text: "newer" },
      old: { pa: NOW - 500, ea: NOW - 1, text: "old, edited" },
    });
    const { client, getSlot } = makeStub({ slots: [row(2, "newer"), row(7, "old", { rev: 3 })] });
    const { rows, maxCursor, revs } = await runHistory(makeParams(client));

    expect(rows.map((r) => new TextDecoder().decode(r.body))).toEqual(["newer", "old, edited"]);
    expect(rows.every((r) => r.name === "message.txt")).toBe(true);
    // The edited post is fetched at its current revision.
    expect(getSlot).toHaveBeenCalledWith(
      "feedtoken01", expect.anything(), "old", expect.objectContaining({ rev: 3 }),
    );
    expect(feedOpen).toHaveBeenCalledWith(expect.objectContaining({ expectSlotId: "old", expectRev: 3 }));
    expect(maxCursor).toBe(7);
    expect(revs.get("old")).toBe(3);
  });

  it("never fetches a deleted post, but its tombstone still moves the cursor", async () => {
    posts({ s1: { text: "still here" } });
    const { client, getSlot } = makeStub({
      slots: [row(1, "s1"), row(9, "gone", { deleted: 1, size: 0 })],
    });
    const { rows, maxCursor } = await runHistory(makeParams(client));
    expect(rows).toHaveLength(1);
    expect(getSlot).toHaveBeenCalledTimes(1);
    expect(maxCursor).toBe(9);
  });

  it("skips foreign/undecryptable posts but still reports the max cursor", async () => {
    posts({});
    const { client } = makeStub({ slots: [row(4, "s1")] });

    const { rows, maxCursor, revs } = await runHistory(makeParams(client));
    expect(rows).toEqual([]);
    expect(maxCursor).toBe(4); // cursor advances so the live watch won't re-fetch it
    expect(revs.size).toBe(0);
  });

  it("drops a post whose sender identity key changed (spoof)", async () => {
    posts({ s1: { sik: "99".repeat(32), text: "x" } });
    const { client } = makeStub({ slots: [row(1, "s1")] });

    const { rows } = await runHistory(makeParams(client));
    expect(rows).toEqual([]);
  });

  it("returns no rows and preserves the cursor when listSlots fails", async () => {
    const { client, getSlot } = makeStub({ slots: { error: new Error("relay down") } });
    const p = makeParams(client);

    const { rows, maxCursor } = await runHistory(p);
    expect(rows).toEqual([]);
    expect(getSlot).not.toHaveBeenCalled();
    expect(maxCursor).toBe(p.feed.last_seq);
  });

  it("bails without touching the store when the signal is already aborted", async () => {
    posts({ s1: { text: "x" } });
    const { client, getSlot } = makeStub({ slots: [row(1, "s1")] });
    const p = makeParams(client);
    const ac = new AbortController();
    ac.abort();
    p.signal = ac.signal;

    const { rows } = await runHistory(p);
    expect(getSlot).not.toHaveBeenCalled();
    expect(rows).toEqual([]);
  });
});
