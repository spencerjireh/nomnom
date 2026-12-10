// Unit tests for FeedClient's post routes: which path and method each call
// signs and sends, and how the relay's answers map to results. `fetch` is
// mocked. Mutation parameters (revision, pin, blob id) live in the path
// because the request MAC covers method + path + time and nothing else.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FeedClient } from "../src/relay/feed-client";
import { RelayError, friendlyRelayMessage } from "../src/relay/errors";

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
  it("creates at the bare slot path and edits under /rev/<n>", async () => {
    await client().putSlot(FEED, KEY, "s1", BODY);
    await client().putSlot(FEED, KEY, "s1", BODY, { rev: 2 });
    expect(call(0)).toEqual(["PUT", "/feeds/feedtoken01/slots/s1"]);
    expect(call(1)).toEqual(["PUT", "/feeds/feedtoken01/slots/s1/rev/2"]);
  });

  it("reads a revision; 404 is null, not an error", async () => {
    fetchMock.mockResolvedValueOnce(new Response(BODY, { status: 200 }));
    const got = await client().getSlot(FEED, KEY, "s1", { rev: 3 });
    expect(new Uint8Array(got!)).toEqual(BODY);
    expect(call(0)).toEqual(["GET", "/feeds/feedtoken01/slots/s1/rev/3"]);

    fetchMock.mockResolvedValueOnce(answer(404, { error: "not-found" }));
    expect(await client().getSlot(FEED, KEY, "s1")).toBeNull();
    expect(call(1)).toEqual(["GET", "/feeds/feedtoken01/slots/s1"]);
  });

  it("an edit that lost the race surfaces as rev-conflict", async () => {
    fetchMock.mockResolvedValueOnce(answer(409, { error: "rev-conflict" }));
    const err = await client().putSlot(FEED, KEY, "s1", BODY, { rev: 2 }).catch((e) => e);
    expect(err).toBeInstanceOf(RelayError);
    expect(err).toMatchObject({ status: 409, reason: "rev-conflict" });
    expect(friendlyRelayMessage(err)).toContain("changed on another device");
  });

  it("uploads and fetches attachments under their post's slot", async () => {
    await client().putBlob(FEED, KEY, "s1", "b1", BODY);
    expect(call(0)).toEqual(["PUT", "/feeds/feedtoken01/slots/s1/blobs/b1"]);

    fetchMock.mockResolvedValueOnce(answer(404, { error: "not-found" }));
    expect(await client().getBlob(FEED, KEY, "s1", "b1")).toBeNull();
    expect(call(1)).toEqual(["GET", "/feeds/feedtoken01/slots/s1/blobs/b1"]);
  });

  it("a full channel is a 507 with a message that says what to do", async () => {
    fetchMock.mockResolvedValueOnce(answer(507, { error: "quota-exceeded" }));
    const err = await client().putBlob(FEED, KEY, "s1", "b1", BODY).catch((e) => e);
    expect(err).toMatchObject({ status: 507, reason: "quota-exceeded" });
    expect(friendlyRelayMessage(err)).toContain("channel is full");
  });

  it("pins with PUT and unpins with DELETE on /pin", async () => {
    await client().setPinned(FEED, KEY, "s1", true);
    await client().setPinned(FEED, KEY, "s1", false);
    expect(call(0)).toEqual(["PUT", "/feeds/feedtoken01/slots/s1/pin"]);
    expect(call(1)).toEqual(["DELETE", "/feeds/feedtoken01/slots/s1/pin"]);
  });

  it("delete resolves whether the post was there or already gone", async () => {
    await client().deleteSlot(FEED, KEY, "s1");
    fetchMock.mockResolvedValueOnce(answer(404, { error: "not-found" }));
    await client().deleteSlot(FEED, KEY, "s1");
    expect(call(1)).toEqual(["DELETE", "/feeds/feedtoken01/slots/s1"]);
  });

  it("follows the relay's pages until `more` is false", async () => {
    const row = (seq: number, over = {}) => ({
      seq, slot_id: `s${seq}`, created_at: 5, size: 9, rev: 1, pinned: 0, deleted: 0, ...over,
    });
    fetchMock
      .mockResolvedValueOnce(answer(200, { slots: [row(1), row(2)], more: true }))
      .mockResolvedValueOnce(answer(200, { slots: [row(5, { deleted: 1 })], more: false }));
    const rows = await client().listSlots(FEED, KEY, { since: 0 });
    expect(rows.map((r) => [r.seq, r.deleted])).toEqual([[1, 0], [2, 0], [5, 1]]);
    expect(call(0)[1]).toBe("/feeds/feedtoken01/slots?since=0");
    expect(call(1)[1]).toBe("/feeds/feedtoken01/slots?since=2");
  });

  it("does not loop on a page that claims more but makes no progress", async () => {
    fetchMock.mockResolvedValue(answer(200, { slots: [], more: true }));
    expect(await client().listSlots(FEED, KEY, { since: 4 })).toEqual([]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("reports storage use from /meta", async () => {
    fetchMock.mockResolvedValueOnce(
      answer(200, { created_at: 1, last_used_at: 2, used: 1024, quota: 5368709120 }),
    );
    expect(await client().getMeta(FEED, KEY)).toMatchObject({ used: 1024, quota: 5368709120 });
  });
});
