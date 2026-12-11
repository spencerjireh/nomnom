// Unit tests for runPost and runEdit: the order they talk to the relay in,
// what the sealed post is asked to say, and progress. The crypto worker and
// the roster refresh are mocked; the relay client is a stub.

import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../src/worker/cryptoClient", () => ({
  cryptoClient: { feedSeal: vi.fn(), blobSeal: vi.fn(), feedOpen: vi.fn() },
}));
vi.mock("../src/orchestration/feed-actions", async (orig) => ({
  ...(await orig<typeof import("../src/orchestration/feed-actions")>()),
  refreshRoster: vi.fn(),
}));

import { runEdit, runPost, type PostFile } from "../src/orchestration/post";
import { cryptoClient } from "../src/worker/cryptoClient";
import { refreshRoster, type FeedContext } from "../src/orchestration/feed-actions";
import { RelayError } from "../src/relay/errors";
import type { Channel, FeedPost, Identity } from "../src/types";

const feedSeal = vi.mocked(cryptoClient.feedSeal);
const blobSeal = vi.mocked(cryptoClient.blobSeal);
const mockedRefresh = vi.mocked(refreshRoster);

const feed: Channel = {
  name: "channel",
  feed_id: "feedtoken01",
  relay_url: "https://relay.test",
  auth_key: "11".repeat(32),
  feed_key: "22".repeat(32),
  joined_at: 1_700_000_000,
  member_id: "me",
  members_cache: [],
};
const identity: Identity = { name: "laptop", device_id: "dev", sig_priv: "00", sig_pub: "aa" };

function file(name: string, size: number, mime = ""): PostFile {
  return { name, size, mime, read: async () => new ArrayBuffer(size) };
}

function harness() {
  const order: string[] = [];
  const putBlob = vi.fn(
    async (
      _f: string,
      _k: Uint8Array,
      _s: string,
      bid: string,
      _body: Uint8Array,
      _signal?: AbortSignal,
      onProgress?: (fraction: number) => void,
    ) => {
      onProgress?.(0.5);
      onProgress?.(1);
      order.push(`blob:${bid}`);
    },
  );
  const putPost = vi.fn(async () => void order.push("post"));
  const getPostBody = vi.fn(async (): Promise<ArrayBuffer | null> => null);
  const ctx: FeedContext = {
    feed,
    identity,
    authKey: new Uint8Array(32),
    feedKeyHex: "00".repeat(32),
    client: { putBlob, putPost, getPostBody } as unknown as FeedContext["client"],
  };
  const progress: number[] = [];
  const base = {
    feed,
    identity,
    hooks: { isPinned: () => true, pinPeer: () => {} },
    onProgress: (f: number) => progress.push(f),
    signal: new AbortController().signal,
    ctx,
  };
  return { order, putBlob, putPost, getPostBody, progress, base };
}

beforeEach(() => {
  feedSeal.mockReset().mockResolvedValue(new ArrayBuffer(8));
  blobSeal.mockReset().mockImplementation(async (req, onProgress) => {
    onProgress?.("xor", 0.5);
    onProgress?.("xor", 1);
    return { blob: new ArrayBuffer(49), fs: req.data.byteLength, ch: "ab".repeat(32) };
  });
  mockedRefresh.mockReset().mockResolvedValue([]);
});

describe("runPost", () => {
  it("publishes text and files as one post: every file first, then the post that names them", async () => {
    const h = harness();
    const post = await runPost({
      ...h.base,
      text: "see attached #work",
      files: [file("a.txt", 16, "text/plain"), file("b.png", 48, "image/png")],
    });

    const req = feedSeal.mock.calls[0][0];
    expect(req.text).toBe("see attached #work");
    expect(req.postId).toBe(post.sid);
    expect(req.attachments).toEqual([
      { bid: expect.stringMatching(/^[A-Za-z0-9_-]{12}$/), fn: "a.txt", fs: 16, ch: "ab".repeat(32), mime: "text/plain" },
      { bid: expect.stringMatching(/^[A-Za-z0-9_-]{12}$/), fn: "b.png", fs: 48, ch: "ab".repeat(32), mime: "image/png" },
    ]);
    const [a, b] = req.attachments;
    expect(a.bid).not.toBe(b.bid);
    expect(h.order).toEqual([`blob:${a.bid}`, `blob:${b.bid}`, "post"]);
    expect(h.putBlob).toHaveBeenCalledWith(
      "feedtoken01", expect.anything(), post.sid, a.bid, expect.anything(), expect.anything(), expect.any(Function),
    );

    // What the device should now hold, before the relay echoes it back.
    expect(post).toMatchObject({
      rev: 1, seq: 0, smid: "me", sik: "aa", senderName: "laptop", ea: 0,
      text: "see attached #work", att: req.attachments, pinned: false,
    });
    expect(post.pa).toBe(req.postedAt);
  });

  it("progress never goes backwards and ends at 1", async () => {
    const h = harness();
    await runPost({ ...h.base, text: "", files: [file("a.bin", 100), file("b.bin", 300)] });
    expect(h.progress[0]).toBe(0);
    for (let i = 1; i < h.progress.length; i++) {
      expect(h.progress[i]).toBeGreaterThanOrEqual(h.progress[i - 1]);
    }
    expect(h.progress.at(-1)).toBe(1);
    expect(Math.max(...h.progress.slice(0, -1))).toBeLessThan(1);
  });

  it("publishes under the id it is given, without asking the relay first", async () => {
    const h = harness();
    const post = await runPost({ ...h.base, text: "x", files: [], postId: "chosen-id" });
    expect(post.sid).toBe("chosen-id");
    expect(feedSeal.mock.calls[0][0].postId).toBe("chosen-id");
    expect(h.getPostBody).not.toHaveBeenCalled();
  });

  it("a resumed send that already got through publishes nothing again", async () => {
    const h = harness();
    h.getPostBody.mockResolvedValueOnce(new ArrayBuffer(8));
    vi.mocked(cryptoClient.feedOpen).mockResolvedValueOnce({
      v: 1, sid: "chosen-id", rev: 1, smid: "me", sik: "aa", pa: 777, ea: 0, text: "x",
      att: [{ bid: "b1", fn: "a.txt", fs: 1, ch: "ab".repeat(32), mime: "" }],
    } as never);
    const post = await runPost({
      ...h.base, text: "x", files: [file("a.txt", 1)], postId: "chosen-id", resume: true,
    });
    expect(h.order).toEqual([]); // no upload, no second post
    expect(post).toMatchObject({ sid: "chosen-id", rev: 1, pa: 777, text: "x", senderName: "laptop" });
    expect(post.att).toHaveLength(1);
    expect(vi.mocked(cryptoClient.feedOpen).mock.calls[0][0]).toMatchObject({
      expectPostId: "chosen-id", expectRev: 1,
    });
    expect(h.progress.at(-1)).toBe(1);
  });

  it("a resumed send that never got through publishes normally", async () => {
    const h = harness();
    const post = await runPost({ ...h.base, text: "x", files: [], postId: "chosen-id", resume: true });
    expect(h.getPostBody).toHaveBeenCalledTimes(1);
    expect(h.order).toEqual(["post"]);
    expect(post.sid).toBe("chosen-id");
  });

  it("a text-only post uploads no blobs", async () => {
    const h = harness();
    const post = await runPost({ ...h.base, text: "just a note", files: [] });
    expect(h.order).toEqual(["post"]);
    expect(blobSeal).not.toHaveBeenCalled();
    expect(post.att).toEqual([]);
  });

  it("publishes no post when an upload fails", async () => {
    const h = harness();
    h.putBlob.mockRejectedValueOnce(new RelayError(507, "quota-exceeded"));
    await expect(runPost({ ...h.base, text: "x", files: [file("a.bin", 10)] })).rejects.toMatchObject({
      status: 507,
    });
    expect(h.putPost).not.toHaveBeenCalled();
  });

  it("refuses an empty post, too many files, an oversized file, and a file that changed", async () => {
    const h = harness();
    await expect(runPost({ ...h.base, text: "", files: [] })).rejects.toThrow("nothing to post");
    await expect(
      runPost({ ...h.base, text: "", files: Array.from({ length: 33 }, (_, i) => file(`${i}`, 1)) }),
    ).rejects.toThrow("too many attachments");
    await expect(
      runPost({ ...h.base, text: "", files: [file("huge", 100 * 1024 * 1024 + 1)] }),
    ).rejects.toThrow("too large");
    await expect(
      runPost({ ...h.base, text: "", files: [{ name: "gone.txt", size: 10, read: async () => new ArrayBuffer(0) }] }),
    ).rejects.toThrow("choose it again");
    expect(h.putBlob).not.toHaveBeenCalled();
    expect(h.putPost).not.toHaveBeenCalled();
  });

  it("drops an absurd media type instead of failing the post", async () => {
    const h = harness();
    await runPost({ ...h.base, text: "", files: [file("a", 1, "x".repeat(200)), file("b", 1, "téxt/plain")] });
    expect(feedSeal.mock.calls[0][0].attachments.map((a) => a.mime)).toEqual(["", ""]);
  });

  it("still posts when the roster cannot be refreshed", async () => {
    const h = harness();
    mockedRefresh.mockRejectedValueOnce(new Error("offline"));
    await runPost({ ...h.base, text: "x", files: [] });
    expect(h.putPost).toHaveBeenCalledTimes(1);
  });
});

describe("runEdit", () => {
  const original: FeedPost = {
    sid: "slot-1", rev: 2, seq: 9, smid: "other", sik: "bb", senderName: "phone",
    pa: 1_700_000_100, ea: 1_700_000_200, text: "before",
    att: [{ bid: "b1", fn: "a.txt", fs: 3, ch: "cd".repeat(32), mime: "text/plain" }],
    pinned: true,
  };

  it("reseals the same slot one revision up, keeping posted-at and the files", async () => {
    const h = harness();
    const next = await runEdit({ feed, identity, post: original, text: "after", ctx: h.base.ctx });

    const req = feedSeal.mock.calls[0][0];
    expect(req).toMatchObject({
      postId: "slot-1", rev: 3, postedAt: original.pa, text: "after", attachments: original.att,
      senderMemberId: "me",
    });
    expect(req.editedAt).toBeGreaterThanOrEqual(original.pa);
    expect(h.putPost).toHaveBeenCalledWith(
      "feedtoken01", expect.anything(), "slot-1", expect.anything(), expect.objectContaining({ rev: 3 }),
    );
    // The new revision is this device's; the pin and seq are the relay's.
    expect(next).toMatchObject({
      sid: "slot-1", rev: 3, text: "after", pa: original.pa, ea: req.editedAt,
      smid: "me", sik: "aa", senderName: "laptop", pinned: true, seq: 9, att: original.att,
    });
  });

  it("passes the relay's conflict through and changes nothing", async () => {
    const h = harness();
    h.putPost.mockRejectedValueOnce(new RelayError(409, "rev-conflict"));
    await expect(
      runEdit({ feed, identity, post: original, text: "after", ctx: h.base.ctx }),
    ).rejects.toMatchObject({ status: 409, reason: "rev-conflict" });
  });

  it("refuses to empty a post that has no files", async () => {
    const h = harness();
    await expect(
      runEdit({ feed, identity, post: { ...original, att: [] }, text: "", ctx: h.base.ctx }),
    ).rejects.toThrow("needs text or a file");
    // Emptying the text of a post with files is fine.
    await runEdit({ feed, identity, post: original, text: "", ctx: h.base.ctx });
    expect(h.putPost).toHaveBeenCalledTimes(1);
  });
});
