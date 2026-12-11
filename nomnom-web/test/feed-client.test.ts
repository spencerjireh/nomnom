// Unit tests for FeedClient's post routes: which path and method each call
// signs and sends, and how the relay's answers map to results. `fetch` is
// mocked. Mutation parameters (revision, pin, blob id) live in the path
// because the request MAC covers method + path + time and nothing else.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FeedClient, throttleWaitMs } from "../src/relay/feed-client";
import { RelayError, friendlyRelayMessage, isTransient } from "../src/relay/errors";

const FEED = "feedtoken01";
const KEY = new Uint8Array(32).fill(7);
const BODY = new Uint8Array([1, 2, 3]);

let fetchMock: ReturnType<typeof vi.fn>;
const client = () => new FeedClient("https://relay.test/");

function answer(status: number, body: unknown = null): Response {
  return new Response(body === null ? null : JSON.stringify(body), { status });
}

/** [method, path+query] of the nth fetch. */
function call(n = 0): [string, string] {
  const [url, init] = fetchMock.mock.calls[n];
  expect(init.headers.Authorization).toMatch(/^NMNM-FEEDKEY-SHA256 \d+:[0-9a-f]{64}$/);
  return [init.method, String(url).replace("https://relay.test", "")];
}

beforeEach(() => {
  fetchMock = vi.fn(async () => answer(204));
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("FeedClient posts", () => {
  it("creates at the bare post path and edits under /rev/<n>", async () => {
    await client().putPost(FEED, KEY, "s1", BODY);
    await client().putPost(FEED, KEY, "s1", BODY, { rev: 2 });
    expect(call(0)).toEqual(["PUT", "/feeds/feedtoken01/posts/s1"]);
    expect(call(1)).toEqual(["PUT", "/feeds/feedtoken01/posts/s1/rev/2"]);
  });

  it("an upload declares the SHA-256 of its body; a request without one declares nothing", async () => {
    await client().putPost(FEED, KEY, "s1", new TextEncoder().encode("abc"));
    await client().getMeta(FEED, KEY).catch(() => undefined);
    expect(fetchMock.mock.calls[0][1].headers["X-Nomnom-Sha256"]).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    expect(fetchMock.mock.calls[1][1].headers["X-Nomnom-Sha256"]).toBeUndefined();
  });

  it("reads a revision; 404 is null, not an error", async () => {
    fetchMock.mockResolvedValueOnce(new Response(BODY, { status: 200 }));
    const got = await client().getPostBody(FEED, KEY, "s1", { rev: 3 });
    expect(new Uint8Array(got!)).toEqual(BODY);
    expect(call(0)).toEqual(["GET", "/feeds/feedtoken01/posts/s1/rev/3"]);

    fetchMock.mockResolvedValueOnce(answer(404, { error: "not-found" }));
    expect(await client().getPostBody(FEED, KEY, "s1")).toBeNull();
    expect(call(1)).toEqual(["GET", "/feeds/feedtoken01/posts/s1"]);
  });

  it("an edit that lost the race surfaces as rev-conflict", async () => {
    fetchMock.mockResolvedValueOnce(answer(409, { error: "rev-conflict" }));
    const err = await client().putPost(FEED, KEY, "s1", BODY, { rev: 2 }).catch((e) => e);
    expect(err).toBeInstanceOf(RelayError);
    expect(err).toMatchObject({ status: 409, reason: "rev-conflict" });
    expect(friendlyRelayMessage(err)).toContain("changed on another device");
  });

  it("uploads and fetches attachments under their post's slot", async () => {
    await client().putBlob(FEED, KEY, "s1", "b1", BODY);
    expect(call(0)).toEqual(["PUT", "/feeds/feedtoken01/posts/s1/blobs/b1"]);

    fetchMock.mockResolvedValueOnce(answer(404, { error: "not-found" }));
    expect(await client().getBlob(FEED, KEY, "s1", "b1")).toBeNull();
    expect(call(1)).toEqual(["GET", "/feeds/feedtoken01/posts/s1/blobs/b1"]);
  });

  it("a full channel is a 507 with a message that says what to do", async () => {
    fetchMock.mockResolvedValueOnce(answer(507, { error: "quota-exceeded" }));
    const err = await client().putBlob(FEED, KEY, "s1", "b1", BODY).catch((e) => e);
    expect(err).toMatchObject({ status: 507, reason: "quota-exceeded" });
    expect(friendlyRelayMessage(err)).toContain("channel is full");
  });

  it("a throttle carries how long the relay asked us to wait", async () => {
    fetchMock.mockResolvedValueOnce(answer(429, { error: "rate-limited", retry_after: 420 }));
    const err = await client().getMeta(FEED, KEY).catch((e) => e);
    expect(err).toMatchObject({ status: 429, reason: "rate-limited", retryAfter: 420 });
    expect(throttleWaitMs(err)).toBe(420_000);
    expect(friendlyRelayMessage(err)).toContain("about 7 minutes");
    expect(isTransient(err)).toBe(true);
    // Without a number, a minute.
    expect(throttleWaitMs(new RelayError(429, "rate-limited"))).toBe(60_000);
  });

  it("tells errors worth retrying unchanged from ones that need the user", () => {
    expect(isTransient(new TypeError("Failed to fetch"))).toBe(true);
    expect(isTransient(new RelayError(503, "storage-unavailable"))).toBe(true);
    expect(isTransient(new RelayError(507, "quota-exceeded"))).toBe(false);
    expect(isTransient(new RelayError(413, "too-large"))).toBe(false);
    expect(isTransient(new RelayError(401, "unauthorized"))).toBe(false);
    expect(isTransient(new Error("a.txt changed or could not be read"))).toBe(false);
    expect(friendlyRelayMessage(new TypeError("Failed to fetch"))).toContain("Could not reach the relay");
  });

  it("pins with PUT and unpins with DELETE on /pin", async () => {
    await client().setPinned(FEED, KEY, "s1", true);
    await client().setPinned(FEED, KEY, "s1", false);
    expect(call(0)).toEqual(["PUT", "/feeds/feedtoken01/posts/s1/pin"]);
    expect(call(1)).toEqual(["DELETE", "/feeds/feedtoken01/posts/s1/pin"]);
  });

  it("delete resolves whether the post was there or already gone", async () => {
    await client().deletePost(FEED, KEY, "s1");
    fetchMock.mockResolvedValueOnce(answer(404, { error: "not-found" }));
    await client().deletePost(FEED, KEY, "s1");
    expect(call(1)).toEqual(["DELETE", "/feeds/feedtoken01/posts/s1"]);
  });

  it("follows the relay's pages until `more` is false", async () => {
    const row = (seq: number, over = {}) => ({
      seq, post_id: `s${seq}`, created_at: 5, size: 9, rev: 1, pinned: 0, deleted: 0, ...over,
    });
    fetchMock
      .mockResolvedValueOnce(answer(200, { posts: [row(1), row(2)], more: true }))
      .mockResolvedValueOnce(answer(200, { posts: [row(5, { deleted: 1 })], more: false }));
    const rows = await client().listPosts(FEED, KEY, { since: 0 });
    expect(rows.map((r) => [r.seq, r.deleted])).toEqual([[1, 0], [2, 0], [5, 1]]);
    expect(call(0)[1]).toBe("/feeds/feedtoken01/posts?since=0");
    expect(call(1)[1]).toBe("/feeds/feedtoken01/posts?since=2");
  });

  it("does not loop on a page that claims more but makes no progress", async () => {
    fetchMock.mockResolvedValue(answer(200, { posts: [], more: true }));
    expect(await client().listPosts(FEED, KEY, { since: 4 })).toEqual([]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("reports storage use from /meta", async () => {
    fetchMock.mockResolvedValueOnce(
      answer(200, { created_at: 1, last_used_at: 2, used: 1024, quota: 5368709120 }),
    );
    expect(await client().getMeta(FEED, KEY)).toMatchObject({ used: 1024, quota: 5368709120 });
  });
});
