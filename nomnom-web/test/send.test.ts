// Unit test for runSend: the order it talks to the relay in, what the post
// says about its attachment, and its progress reporting. The crypto worker and
// the feed context/roster are mocked so we can drive the seal phase's progress
// callback (which ends at 1.0) and assert the overall progress the composer
// sees never regresses.

import { describe, expect, it, vi } from "vitest";

vi.mock("../src/worker/cryptoClient", () => ({
  cryptoClient: { feedSeal: vi.fn(), blobSeal: vi.fn() },
}));
vi.mock("../src/orchestration/feed-actions", () => ({
  feedContext: vi.fn(),
  refreshRoster: vi.fn(),
}));

import { runSend } from "../src/orchestration/send";
import { cryptoClient } from "../src/worker/cryptoClient";
import { feedContext, refreshRoster } from "../src/orchestration/feed-actions";
import type { FeedContext } from "../src/orchestration/feed-actions";
import type { Feed, Identity, Member } from "../src/types";

const feedSeal = vi.mocked(cryptoClient.feedSeal);
const blobSeal = vi.mocked(cryptoClient.blobSeal);
const mockedContext = vi.mocked(feedContext);
const mockedRefresh = vi.mocked(refreshRoster);

function makeFeed(): Feed {
  return {
    name: "channel",
    feed_id: "feedtoken01",
    relay_url: "https://relay.test",
    auth_key: "11".repeat(32),
    feed_key: "22".repeat(32),
    joined_at: 1_700_000_000,
    member_id: "me",
    members_cache: [],
    last_seq: 0,
    auto_save: false,
  };
}

const identity: Identity = { name: "me", device_id: "dev", sig_priv: "00", sig_pub: "aa" };

describe("runSend", () => {
  it("uploads the file, then the post that names it; progress never regresses", async () => {
    const order: string[] = [];
    const putSlot = vi.fn(async () => void order.push("post"));
    const putBlob = vi.fn(async () => void order.push("blob"));
    mockedContext.mockReturnValue({
      feed: makeFeed(),
      identity,
      authKey: new Uint8Array(32),
      feedKeyHex: "00".repeat(32),
      client: { putSlot, putBlob } as unknown as FeedContext["client"],
    });
    const roster: Member[] = [
      { member_id: "me", identity_pubkey: "aa", name: "me" },
      { member_id: "other", identity_pubkey: "bb", name: "bob" },
    ];
    mockedRefresh.mockResolvedValue(roster);
    // The XOR pass drives its own fraction up to 1.0 — the pre-fix source of the
    // backward jump when the upload phase then reset it to 0.95.
    blobSeal.mockImplementation(async (_req, onProgress) => {
      onProgress?.("xor", 0.5);
      onProgress?.("xor", 1);
      return { blob: new ArrayBuffer(65), fs: 16, ch: "ab".repeat(32) };
    });
    feedSeal.mockResolvedValue(new ArrayBuffer(8));

    const seen: number[] = [];
    const result = await runSend({
      feed: makeFeed(),
      identity,
      payload: { name: "x.txt", data: new ArrayBuffer(16), mime: "text/plain" },
      hooks: {
        isPinned: () => true,
        pinPeer: () => {},
      },
      onProgress: (f) => seen.push(f),
      signal: new AbortController().signal,
    });

    expect(result.recipients).toBe(1);
    // The slot id the post landed in is reported so the row can be deleted later.
    expect(typeof result.slotId).toBe("string");
    expect(putSlot).toHaveBeenCalledWith(
      "feedtoken01",
      expect.anything(),
      result.slotId,
      expect.anything(),
      expect.anything(),
    );
    // The attachment goes up first, under the post's slot; the post then
    // carries the size and hash the worker measured, so receivers can check
    // the file against the sender's signature.
    expect(order).toEqual(["blob", "post"]);
    const sealReq = feedSeal.mock.calls[0][0];
    expect(sealReq.slotId).toBe(result.slotId);
    expect(sealReq.text).toBe("");
    expect(sealReq.attachments).toEqual([
      { bid: expect.stringMatching(/^[A-Za-z0-9_-]{12}$/), fn: "x.txt", fs: 16, ch: "ab".repeat(32), mime: "text/plain" },
    ]);
    expect(putBlob).toHaveBeenCalledWith(
      "feedtoken01", expect.anything(), result.slotId, sealReq.attachments[0].bid, expect.anything(), expect.anything(),
    );
    expect(seen.length).toBeGreaterThan(0);
    for (let i = 1; i < seen.length; i++) {
      expect(seen[i]).toBeGreaterThanOrEqual(seen[i - 1]);
    }
    expect(seen[seen.length - 1]).toBe(1);
    // The seal phase must stay within its sub-range, not touch 1.0 early.
    const beforeDone = seen.filter((f) => f < 1);
    expect(Math.max(...beforeDone)).toBeLessThanOrEqual(0.98);
  });
});

describe("runSend failures", () => {
  it("publishes no post when the attachment upload fails", async () => {
    const putSlot = vi.fn();
    const putBlob = vi.fn(() => Promise.reject(new Error("relay 507: quota-exceeded")));
    mockedContext.mockReturnValue({
      feed: makeFeed(),
      identity,
      authKey: new Uint8Array(32),
      feedKeyHex: "00".repeat(32),
      client: { putSlot, putBlob } as unknown as FeedContext["client"],
    });
    mockedRefresh.mockResolvedValue([]);
    blobSeal.mockResolvedValue({ blob: new ArrayBuffer(65), fs: 16, ch: "ab".repeat(32) });
    await expect(
      runSend({
        feed: makeFeed(),
        identity,
        payload: { name: "x.txt", data: new ArrayBuffer(16) },
        hooks: { isPinned: () => true, pinPeer: () => {} },
        onProgress: () => {},
        signal: new AbortController().signal,
      }),
    ).rejects.toThrow("quota-exceeded");
    expect(putSlot).not.toHaveBeenCalled();
  });

  it("refuses an empty payload before touching the relay", async () => {
    await expect(
      runSend({
        feed: makeFeed(),
        identity,
        payload: { name: "x.txt", data: new ArrayBuffer(0) },
        hooks: { isPinned: () => true, pinPeer: () => {} },
        onProgress: () => {},
        signal: new AbortController().signal,
      }),
    ).rejects.toThrow("payload is empty");
  });
});
