// Tests for the glue in state/actions.ts: that the store (what is on screen)
// and the post cache (what the next load shows) change together, and what
// each action does on failure. Orchestration and the crypto worker are
// mocked; the store and the (in-memory) post cache are real.

import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../src/worker/cryptoClient", () => ({
  cryptoClient: { blobOpen: vi.fn(), cancel: vi.fn(), deriveChannel: vi.fn() },
}));
vi.mock("../src/orchestration/post", () => ({ runPost: vi.fn(), runEdit: vi.fn() }));
vi.mock("../src/orchestration/sync", () => ({ runSync: vi.fn() }));
vi.mock("../src/orchestration/feed-actions", () => ({
  feedContext: vi.fn(),
  openFeed: vi.fn(),
  joinFeed: vi.fn(),
  leaveFeed: vi.fn(async () => {}),
  memberCard: vi.fn((id: { sig_pub: string; name: string }, memberId: string) => ({
    member_id: memberId,
    identity_pubkey: id.sig_pub,
    name: id.name,
  })),
  refreshRoster: vi.fn(),
}));

import {
  attachmentBytes,
  createChannel,
  createPost,
  deletePost,
  discardPending,
  drainOutbox,
  editPost,
  leaveChannel,
  outboxIdle,
  pinPost,
  removeDevice,
  renameDevice,
  resetDevice,
  retryPending,
  startSync,
  storageUsage,
} from "../src/state/actions";
import { useStore } from "../src/state/store";
import { postStore } from "../src/state/postStore";
import { cryptoClient } from "../src/worker/cryptoClient";
import { runEdit, runPost } from "../src/orchestration/post";
import { runSync } from "../src/orchestration/sync";
import { feedContext, openFeed, refreshRoster } from "../src/orchestration/feed-actions";
import { RelayError } from "../src/relay/errors";
import type { Channel, FeedPost, Identity } from "../src/types";

const FEED_ID = "feedtoken01";
const feed: Channel = {
  name: "channel",
  feed_id: FEED_ID,
  relay_url: "https://relay.test",
  auth_key: "11".repeat(32),
  feed_key: "22".repeat(32),
  joined_at: 1,
  member_id: "me",
  members_cache: [],
};
const identity: Identity = { name: "laptop", device_id: "dev", sig_priv: "00", sig_pub: "aa" };
const ATT = { bid: "b1", fn: "a.txt", fs: 3, ch: "cd".repeat(32), mime: "text/plain" };

function post(sid: string, over: Partial<FeedPost> = {}): FeedPost {
  return {
    sid, rev: 1, seq: 4, smid: "me", sik: "aa", senderName: "laptop",
    pa: 100, ea: 0, text: `text ${sid}`, att: [], pinned: false, ...over,
  };
}

const client = {
  putMember: vi.fn(),
  deleteMember: vi.fn(),
  getMeta: vi.fn(),
  setPinned: vi.fn(),
  deletePost: vi.fn(),
  getBlob: vi.fn(),
};

const cached = async () => (await postStore.load(FEED_ID)).posts.map((p) => p.sid).sort();
const onScreen = () => Object.keys(useStore.getState().posts).sort();

beforeEach(async () => {
  // The outbox is module state: empty it, and let a send in flight finish.
  for (const row of useStore.getState().pending) discardPending(row.id);
  await outboxIdle();
  vi.useRealTimers();
  vi.clearAllMocks();
  await postStore.clear();
  useStore.setState({
    identity, channel: feed, posts: {}, pending: [], postsLoaded: false, channelError: null,
    posting: { sending: null, abort: null }, link: "connecting",
  });
  vi.mocked(feedContext).mockReturnValue({
    feed, identity, authKey: new Uint8Array(32), feedKeyHex: "00".repeat(32),
    client: client as never,
  });
  client.getMeta.mockResolvedValue({ created_at: 1, last_used_at: 1, used: 2048, quota: 5_000_000 });
  client.setPinned.mockResolvedValue(undefined);
  client.deletePost.mockResolvedValue(undefined);
});

/** Put posts on screen and in the cache, as a finished sync would have. */
async function seed(...posts: FeedPost[]) {
  useStore.getState().setPosts(posts);
  await postStore.apply(FEED_ID, { put: posts, cursor: 4 });
}

describe("startSync", () => {
  it("shows the cached posts, then syncs from the cached cursor into store and cache", async () => {
    await postStore.apply(FEED_ID, { put: [post("old")], cursor: 7 });
    vi.mocked(runSync).mockImplementation(async (p) => {
      // The cache was on screen before the network was touched.
      expect(onScreen()).toEqual(["old"]);
      expect(p.cursor).toBe(7);
      expect(p.getPost("old")?.sid).toBe("old");
      await p.onChanges({ put: [post("new", { seq: 8 })], remove: ["old"], cursor: 8 });
    });

    await startSync(feed, new AbortController().signal);
    expect(useStore.getState().postsLoaded).toBe(true);
    expect(onScreen()).toEqual(["new"]);
    expect(await cached()).toEqual(["new"]);
    expect((await postStore.load(FEED_ID)).cursor).toBe(8);
  });

  it("stops with a banner, and never syncs, when the relay does not know the channel", async () => {
    await postStore.apply(FEED_ID, { put: [post("old")] });
    client.getMeta.mockRejectedValue(new RelayError(401, "unauthorized"));
    await startSync(feed, new AbortController().signal);
    expect(runSync).not.toHaveBeenCalled();
    expect(useStore.getState().channelError).toContain("no longer has this channel");
    // What was cached is still readable.
    expect(onScreen()).toEqual(["old"]);
  });

  it("syncs anyway when the probe fails for another reason (offline)", async () => {
    client.getMeta.mockRejectedValue(new TypeError("Failed to fetch"));
    vi.mocked(runSync).mockResolvedValue();
    await startSync(feed, new AbortController().signal);
    expect(runSync).toHaveBeenCalledTimes(1);
    expect(useStore.getState().channelError).toBeNull();
  });

  it("drops changes that arrive after the device left the channel", async () => {
    vi.mocked(runSync).mockImplementation(async (p) => {
      useStore.setState({ channel: null, posts: {} });
      await p.onChanges({ put: [post("late")], cursor: 9 });
    });
    await startSync(feed, new AbortController().signal);
    expect(onScreen()).toEqual([]);
    expect(await cached()).toEqual([]);
  });
});

describe("createPost and the outbox", () => {
  const onDisk = async () => (await postStore.outboxList(FEED_ID)).map((e) => e.text);
  const rows = () => useStore.getState().pending.map((p) => [p.text, p.state]);

  it("shows a row while publishing, then the post, in store and cache; the outbox ends empty", async () => {
    let release!: (p: FeedPost) => void;
    vi.mocked(runPost).mockImplementation(
      (p) =>
        new Promise((resolve) => {
          p.onProgress(0.4);
          release = resolve;
        }),
    );
    // The composer is not kept waiting for the relay.
    expect(await createPost("hello", [{ name: "a.txt", size: 3, mime: "text/plain", data: new Blob(["abc"]) }])).toBe(true);
    await vi.waitFor(() => expect(runPost).toHaveBeenCalled());
    expect(useStore.getState().pending).toMatchObject([
      { text: "hello", files: [{ name: "a.txt", size: 3 }], state: "sending", progress: 0.4 },
    ]);
    expect(await onDisk()).toEqual(["hello"]);
    const sent = vi.mocked(runPost).mock.calls[0][0];
    expect(sent.resume).toBe(false);
    expect(new TextDecoder().decode(await sent.files[0].read())).toBe("abc");

    release(post("fresh", { seq: 0 }));
    await outboxIdle();
    expect(useStore.getState().pending).toEqual([]);
    expect(useStore.getState().posting.sending).toBeNull();
    expect(onScreen()).toEqual(["fresh"]);
    expect(await cached()).toEqual(["fresh"]);
    expect(await onDisk()).toEqual([]);
  });

  it("keeps the relay's copy if sync delivered our post first", async () => {
    vi.mocked(runPost).mockImplementation(async () => {
      useStore.getState().applyPostChanges({ put: [post("fresh", { seq: 12, pinned: true })] });
      return post("fresh", { seq: 0 });
    });
    await createPost("hello", []);
    await outboxIdle();
    expect(useStore.getState().posts.fresh).toMatchObject({ seq: 12, pinned: true });
  });

  it("sends one at a time, oldest first", async () => {
    const order: string[] = [];
    let active = 0;
    vi.mocked(runPost).mockImplementation(async (p) => {
      expect(++active).toBe(1);
      await Promise.resolve();
      order.push(p.text);
      active--;
      return post(`sid-${p.text}`);
    });
    await createPost("one", []);
    await createPost("two", []);
    await createPost("three", []);
    await outboxIdle();
    expect(order).toEqual(["one", "two", "three"]);
    expect(onScreen()).toEqual(["sid-one", "sid-three", "sid-two"]);
  });

  it("offline: the post waits on disk and goes out by itself, under the same id", async () => {
    vi.useFakeTimers();
    vi.mocked(runPost).mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await createPost("written offline", []);
    await outboxIdle();
    expect(rows()).toEqual([["written offline", "waiting"]]);
    expect(useStore.getState().pending[0].error).toContain("Could not reach the relay");
    expect(await onDisk()).toEqual(["written offline"]);
    // A later post queues behind it rather than jumping ahead.
    vi.mocked(runPost).mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await createPost("second", []);
    await outboxIdle();
    expect(vi.mocked(runPost).mock.calls.map((c) => c[0].text)).toEqual(["written offline", "written offline"]);

    vi.mocked(runPost).mockImplementation(async (p) => post(`sid-${p.text}`));
    await vi.advanceTimersByTimeAsync(60_000);
    await outboxIdle();
    expect(rows()).toEqual([]);
    expect(await onDisk()).toEqual([]);
    const calls = vi.mocked(runPost).mock.calls.map((c) => c[0]);
    // Every retry of a post reuses its id and asks the relay if it got through.
    expect(new Set(calls.filter((c) => c.text === "written offline").map((c) => c.postId)).size).toBe(1);
    expect(calls[2]).toMatchObject({ text: "written offline", resume: true });
    expect(calls[3]).toMatchObject({ text: "second", resume: false });
  });

  it("a throttled or struggling relay is waited out too", async () => {
    vi.mocked(runPost).mockRejectedValueOnce(new RelayError(503, "storage-unavailable"));
    await createPost("a", []);
    await outboxIdle();
    expect(rows()).toEqual([["a", "waiting"]]);
    discardPending(useStore.getState().pending[0].id);
  });

  it("a refusal stays as a failed row; later posts go past it; it can be retried or discarded", async () => {
    vi.mocked(runPost).mockRejectedValueOnce(new RelayError(507, "quota-exceeded"));
    await createPost("too much", []);
    await outboxIdle();
    const [row] = useStore.getState().pending;
    expect(row).toMatchObject({ state: "failed" });
    expect(row.error).toContain("channel is full");
    expect(onScreen()).toEqual([]);
    expect(await onDisk()).toEqual(["too much"]);

    vi.mocked(runPost).mockImplementation(async (p) => post(`sid-${p.text}`));
    await createPost("small", []);
    await outboxIdle();
    expect(onScreen()).toEqual(["sid-small"]);
    expect(rows()).toEqual([["too much", "failed"]]);

    retryPending(row.id);
    await outboxIdle();
    expect(onScreen()).toEqual(["sid-small", "sid-too much"]);

    vi.mocked(runPost).mockRejectedValueOnce(new RelayError(413, "too-large"));
    await createPost("huge", []);
    await outboxIdle();
    discardPending(useStore.getState().pending[0].id);
    expect(rows()).toEqual([]);
    await vi.waitFor(async () => expect(await onDisk()).toEqual([]));
  });

  it("canceling a post that is going out stops it and removes it", async () => {
    vi.mocked(runPost).mockImplementation(
      (p) => new Promise((_, reject) => p.signal.addEventListener("abort", () => reject(new Error("aborted")))),
    );
    await createPost("never mind", []);
    await vi.waitFor(() => expect(runPost).toHaveBeenCalled());
    discardPending(useStore.getState().pending[0].id);
    await outboxIdle();
    expect(rows()).toEqual([]);
    expect(onScreen()).toEqual([]);
    expect(await onDisk()).toEqual([]);
  });

  it("discarding a post in the instant before it is sent sends nothing", async () => {
    vi.mocked(runPost).mockImplementation(async (p) => post(`sid-${p.text}`));
    await createPost("changed my mind", []);
    // The drain has started but is still recording the attempt on disk.
    discardPending(useStore.getState().pending[0].id);
    await outboxIdle();
    expect(runPost).not.toHaveBeenCalled();
    expect(onScreen()).toEqual([]);
    expect(await onDisk()).toEqual([]);
  });

  it("after a reload, what was waiting is shown again and sent", async () => {
    await postStore.outboxPut(FEED_ID, {
      id: "e1", postId: "pid-1", text: "from before the reload", files: [], at: 5, tries: 1,
    });
    let seen: unknown;
    vi.mocked(runSync).mockImplementation(async () => {
      seen = rows();
    });
    vi.mocked(runPost).mockImplementation(async (p) => post(p.postId!));
    await startSync(feed, new AbortController().signal);
    await outboxIdle();
    expect(seen).not.toEqual([]); // on screen before the network answered
    expect(vi.mocked(runPost).mock.calls[0][0]).toMatchObject({ postId: "pid-1", resume: true });
    expect(onScreen()).toEqual(["pid-1"]);
    expect(await onDisk()).toEqual([]);
  });

  it("the live connection coming back sends what is waiting", async () => {
    vi.mocked(runPost).mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await createPost("held", []);
    await outboxIdle();
    vi.mocked(runPost).mockImplementation(async (p) => post(`sid-${p.text}`));
    vi.mocked(runSync).mockImplementation(async (p) => p.onLink?.("live"));
    await startSync(feed, new AbortController().signal);
    await outboxIdle();
    expect(useStore.getState().link).toBe("live");
    expect(onScreen()).toEqual(["sid-held"]);
  });

  it("leaving the channel drops its outbox", async () => {
    vi.mocked(runPost).mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await createPost("left behind", []);
    await outboxIdle();
    await leaveChannel();
    expect(await onDisk()).toEqual([]);
    drainOutbox();
    await outboxIdle();
    expect(runPost).toHaveBeenCalledTimes(1);
  });
});

describe("edit, pin, delete", () => {
  it("edit stores the new revision; a conflict throws a message and changes nothing", async () => {
    await seed(post("s1"));
    vi.mocked(runEdit).mockResolvedValueOnce(post("s1", { rev: 2, text: "edited", ea: 200 }));
    await editPost("s1", "edited");
    expect(useStore.getState().posts.s1).toMatchObject({ rev: 2, text: "edited" });
    expect((await postStore.load(FEED_ID)).posts[0]).toMatchObject({ rev: 2, text: "edited" });

    vi.mocked(runEdit).mockRejectedValueOnce(new RelayError(409, "rev-conflict"));
    await expect(editPost("s1", "again")).rejects.toThrow("changed on another device");
    expect(useStore.getState().posts.s1.text).toBe("edited");
  });

  it("pin asks the relay first, then flips the post everywhere local", async () => {
    await seed(post("s1"));
    await pinPost("s1", true);
    expect(client.setPinned).toHaveBeenCalledWith(FEED_ID, expect.anything(), "s1", true);
    expect(useStore.getState().posts.s1.pinned).toBe(true);
    expect((await postStore.load(FEED_ID)).posts[0].pinned).toBe(true);

    client.setPinned.mockRejectedValueOnce(new RelayError(404, "not-found"));
    await expect(pinPost("s1", false)).rejects.toThrow();
    expect(useStore.getState().posts.s1.pinned).toBe(true);
  });

  it("delete removes the post and its cached files only once the relay agreed", async () => {
    await seed(post("s1", { att: [ATT] }), post("s2"));
    await postStore.putBlob(FEED_ID, "s1", "b1", new ArrayBuffer(3));

    client.deletePost.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await expect(deletePost("s1")).rejects.toThrow();
    expect(onScreen()).toEqual(["s1", "s2"]);

    await deletePost("s1");
    expect(onScreen()).toEqual(["s2"]);
    expect(await cached()).toEqual(["s2"]);
    expect(await postStore.getBlob(FEED_ID, "s1", "b1")).toBeNull();
  });
});

describe("attachmentBytes", () => {
  const withFile = post("s1", { att: [ATT] });

  it("downloads once, checks against the signed size and hash, then serves from cache", async () => {
    await seed(withFile);
    client.getBlob.mockResolvedValue(new ArrayBuffer(52));
    vi.mocked(cryptoClient.blobOpen).mockResolvedValue(new Uint8Array([1, 2, 3]).buffer);

    // Two askers at once share one download.
    const [a, b] = await Promise.all([attachmentBytes(withFile, ATT), attachmentBytes(withFile, ATT)]);
    expect(new Uint8Array(a)).toEqual(new Uint8Array([1, 2, 3]));
    expect(b).toBe(a);
    expect(client.getBlob).toHaveBeenCalledTimes(1);
    expect(client.getBlob).toHaveBeenCalledWith(FEED_ID, expect.anything(), "s1", "b1");
    expect(cryptoClient.blobOpen).toHaveBeenCalledWith(
      expect.objectContaining({ attachment: { fs: 3, ch: ATT.ch } }),
    );

    await attachmentBytes(withFile, ATT);
    expect(client.getBlob).toHaveBeenCalledTimes(1); // from the cache
  });

  it("a file that fails its check is an error and is not cached", async () => {
    await seed(withFile);
    client.getBlob.mockResolvedValue(new ArrayBuffer(52));
    vi.mocked(cryptoClient.blobOpen).mockRejectedValue(new Error("feed attachment content hash mismatch"));
    await expect(attachmentBytes(withFile, ATT)).rejects.toThrow("content hash mismatch");
    expect(await postStore.getBlob(FEED_ID, "s1", "b1")).toBeNull();
  });

  it("says so when the file is gone from the relay", async () => {
    await seed(withFile);
    client.getBlob.mockResolvedValue(null);
    await expect(attachmentBytes(withFile, ATT)).rejects.toThrow("no longer on the relay");
  });
});

describe("leaving and resetting", () => {
  it("leave clears this channel's posts from screen and cache", async () => {
    await seed(post("s1"));
    await leaveChannel();
    expect(useStore.getState().channel).toBeNull();
    expect(onScreen()).toEqual([]);
    expect(await postStore.load(FEED_ID)).toEqual({ posts: [], cursor: 0 });
  });

  it("reset clears every cached post", async () => {
    await seed(post("s1"));
    await postStore.apply("another-feed", { put: [post("x")] });
    await resetDevice();
    expect(onScreen()).toEqual([]);
    expect((await postStore.load(FEED_ID)).posts).toEqual([]);
    expect((await postStore.load("another-feed")).posts).toEqual([]);
  });
});

describe("storageUsage", () => {
  it("reports used and quota, or null when the relay cannot be asked", async () => {
    expect(await storageUsage()).toEqual({ used: 2048, quota: 5_000_000 });
    client.getMeta.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    expect(await storageUsage()).toBeNull();
  });
});

describe("devices", () => {
  const roster = [
    { member_id: "me", identity_pubkey: "aa", name: "desk" },
    { member_id: "other", identity_pubkey: "bb", name: "phone" },
  ];

  it("a rename goes on the roster, so other devices see it", async () => {
    vi.mocked(refreshRoster).mockResolvedValue(roster);
    await renameDevice("desk");
    expect(useStore.getState().identity?.name).toBe("desk");
    expect(client.putMember).toHaveBeenCalledWith(
      FEED_ID, expect.anything(), "me", { member_id: "me", identity_pubkey: "aa", name: "desk" },
    );
    expect(useStore.getState().channel?.members_cache).toEqual(roster);
  });

  it("a rename the relay refuses throws, and the local name is kept", async () => {
    client.putMember.mockRejectedValueOnce(new RelayError(503, "storage-unavailable"));
    await expect(renameDevice("desk")).rejects.toThrow();
    expect(useStore.getState().identity?.name).toBe("desk");
  });

  it("removing a device asks the relay strictly, then refreshes the list", async () => {
    vi.mocked(refreshRoster).mockResolvedValue([roster[0]]);
    await removeDevice("other");
    expect(client.deleteMember).toHaveBeenCalledWith(FEED_ID, expect.anything(), "other", undefined, true);
    expect(useStore.getState().channel?.members_cache).toEqual([roster[0]]);

    client.deleteMember.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await expect(removeDevice("other")).rejects.toThrow();
  });
});

describe("createChannel", () => {
  it("uses the relay secret for the one request and keeps it nowhere", async () => {
    vi.mocked(cryptoClient.deriveChannel).mockResolvedValue({
      feedId: "new-feed", authKeyHex: "33".repeat(32), feedKeyHex: "44".repeat(32),
    });
    vi.mocked(openFeed).mockResolvedValue({ ...feed, feed_id: "new-feed" });
    await createChannel({ url: "https://relay.test/", secret: "  the relay secret  " }, "a long password");
    expect(vi.mocked(openFeed).mock.calls[0][0].relay).toEqual({
      url: "https://relay.test",
      secret: "the relay secret",
    });
    expect(useStore.getState().channel?.feed_id).toBe("new-feed");
    expect(JSON.stringify(useStore.getState())).not.toContain("the relay secret");
  });
});
