// Unit tests for FeedClient.watch — the WebSocket frame generator — and the
// parseFrame guard. Node ships a live global WebSocket, so a controllable fake
// is stubbed in for each test.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FeedClient, parseFrame } from "../src/relay/feed-client";
import { RELAY_THROTTLED_WAIT_MS, WS_PING_INTERVAL_MS, WS_RECONNECT_MIN_MS } from "../src/config";
import { RelayError } from "../src/relay/errors";

class FakeWebSocket {
  static instances: FakeWebSocket[] = [];
  static last(): FakeWebSocket {
    return FakeWebSocket.instances[FakeWebSocket.instances.length - 1];
  }
  static readonly OPEN = 1;
  readonly OPEN = 1;
  readyState = 0;
  closed = false;
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: (() => void) | null = null;
  constructor(readonly url: string) {
    FakeWebSocket.instances.push(this);
  }
  send(d: string): void {
    this.sent.push(d);
  }
  close(): void {
    this.closed = true;
    this.readyState = 3;
  }
  // test drivers
  open(): void {
    this.readyState = 1;
    this.onopen?.();
  }
  emit(obj: unknown): void {
    this.onmessage?.({ data: JSON.stringify(obj) });
  }
  emitRaw(s: string): void {
    this.onmessage?.({ data: s });
  }
  drop(): void {
    this.readyState = 3;
    this.onclose?.();
  }
}

const KEY = new Uint8Array(32);
const FEED = "feedtoken01";
let probe: ReturnType<typeof vi.fn>;

beforeEach(() => {
  FakeWebSocket.instances = [];
  vi.stubGlobal("WebSocket", FakeWebSocket);
  // After a socket that never opened, watch() asks the relay why with one
  // signed GET /meta. Default: the channel is fine (a plain network blip).
  probe = vi.fn(async () => new Response('{"created_at":1,"last_used_at":1}', { status: 200 }));
  vi.stubGlobal("fetch", probe);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("parseFrame", () => {
  it("accepts post and member frames", () => {
    const row = { seq: 3, post_id: "s", created_at: 9, size: 120, rev: 2, pinned: 1, deleted: 0 };
    expect(parseFrame(JSON.stringify({ type: "post", ...row }))).toEqual({ type: "post", ...row });
    // A tombstone is a post frame too.
    expect(
      parseFrame(JSON.stringify({ type: "post", ...row, size: 0, pinned: 0, deleted: 1 })),
    ).toMatchObject({ type: "post", post_id: "s", deleted: 1 });
    // Missing row fields read as a plain new post.
    expect(parseFrame(JSON.stringify({ type: "post", seq: 3, post_id: "s", created_at: 9 }))).toEqual({
      type: "post", seq: 3, post_id: "s", created_at: 9, size: 0, rev: 1, pinned: 0, deleted: 0,
    });
    expect(
      parseFrame(
        JSON.stringify({
          type: "member",
          action: "join",
          member: { member_id: "m", identity_pubkey: "p", name: "n", joined_at: 1 },
        }),
      ),
    ).toEqual({
      type: "member",
      action: "join",
      member: { member_id: "m", identity_pubkey: "p", name: "n", joined_at: 1 },
    });
    // The separate `deleted` frame is gone: deletes arrive as tombstone rows.
    expect(parseFrame(JSON.stringify({ type: "deleted", post_id: "s" }))).toBeNull();
  });

  it("rejects pong, non-JSON, unknown types, and malformed frames", () => {
    expect(parseFrame("pong")).toBeNull();
    expect(parseFrame("{not json")).toBeNull();
    expect(parseFrame(JSON.stringify({ type: "nope" }))).toBeNull();
    expect(parseFrame(JSON.stringify({ type: "post", post_id: "s" }))).toBeNull();
    expect(parseFrame(JSON.stringify({ type: "member", action: "join" }))).toBeNull();
    expect(parseFrame(JSON.stringify({ type: "member", action: "kick", member: {} }))).toBeNull();
    expect(parseFrame(new ArrayBuffer(2))).toBeNull();
  });
});

describe("FeedClient.watch", () => {
  it("opens a signed wss URL and yields parsed frames, skipping junk", async () => {
    const client = new FeedClient("https://relay.test");
    const ac = new AbortController();
    const gen = client.watch(FEED, KEY, { getSince: () => 0, signal: ac.signal });

    const first = gen.next();
    await Promise.resolve();
    const ws = FakeWebSocket.last();
    expect(ws.url).toMatch(/^wss:\/\/relay\.test\/feeds\/feedtoken01\/ws\?since=0&auth=\d+:[0-9a-f]{64}$/);

    ws.open();
    ws.emitRaw("pong");
    ws.emitRaw("garbage");
    ws.emit({ type: "post", seq: 1, post_id: "a", created_at: 10 });
    expect((await first).value).toMatchObject({ type: "post", seq: 1, post_id: "a", rev: 1, deleted: 0 });

    ws.emit({ type: "post", seq: 2, post_id: "a", created_at: 10, size: 0, rev: 1, pinned: 0, deleted: 1 });
    expect((await gen.next()).value).toMatchObject({ type: "post", seq: 2, post_id: "a", deleted: 1 });

    ac.abort();
    await gen.return(undefined);
    expect(ws.closed).toBe(true);
  });

  it("reconnects after a drop with the updated cursor and a fresh signature", async () => {
    vi.useFakeTimers();
    const client = new FeedClient("http://localhost:8787");
    const ac = new AbortController();
    let since = 0;
    const gen = client.watch(FEED, KEY, { getSince: () => since, signal: ac.signal });

    const first = gen.next();
    await vi.advanceTimersByTimeAsync(0);
    const ws1 = FakeWebSocket.last();
    expect(ws1.url.startsWith("ws://localhost:8787/")).toBe(true);
    ws1.open();
    ws1.emit({ type: "post", seq: 5, post_id: "a", created_at: 10 });
    expect((await first).value).toMatchObject({ seq: 5 });
    since = 5;

    const second = gen.next();
    await vi.advanceTimersByTimeAsync(0);
    ws1.drop();
    // Backoff before the reconnect; nothing yet.
    await vi.advanceTimersByTimeAsync(WS_RECONNECT_MIN_MS - 1);
    expect(FakeWebSocket.instances).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(FakeWebSocket.instances).toHaveLength(2);
    const ws2 = FakeWebSocket.last();
    expect(ws2.url).toContain("since=5");
    expect(ws2.url.split("auth=")[1]).not.toBe(ws1.url.split("auth=")[1]);

    ws2.open();
    ws2.emit({ type: "post", seq: 6, post_id: "b", created_at: 11 });
    expect((await second).value).toMatchObject({ seq: 6 });

    ac.abort();
    await gen.return(undefined);
  });

  it("doubles the backoff across consecutive failures and resets on open", async () => {
    vi.useFakeTimers();
    const client = new FeedClient("https://relay.test");
    const ac = new AbortController();
    const gen = client.watch(FEED, KEY, { getSince: () => 0, signal: ac.signal });

    const pending = gen.next();
    await vi.advanceTimersByTimeAsync(0);
    FakeWebSocket.last().drop(); // never opened → 1s
    await vi.advanceTimersByTimeAsync(WS_RECONNECT_MIN_MS);
    expect(FakeWebSocket.instances).toHaveLength(2);
    FakeWebSocket.last().drop(); // → 2s
    await vi.advanceTimersByTimeAsync(WS_RECONNECT_MIN_MS * 2 - 1);
    expect(FakeWebSocket.instances).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(FakeWebSocket.instances).toHaveLength(3);
    FakeWebSocket.last().drop(); // → 4s
    await vi.advanceTimersByTimeAsync(WS_RECONNECT_MIN_MS * 4 - 1);
    expect(FakeWebSocket.instances).toHaveLength(3);
    await vi.advanceTimersByTimeAsync(1);
    expect(FakeWebSocket.instances).toHaveLength(4);

    // An open resets the backoff to the minimum.
    FakeWebSocket.last().open();
    FakeWebSocket.last().drop();
    await vi.advanceTimersByTimeAsync(WS_RECONNECT_MIN_MS);
    expect(FakeWebSocket.instances).toHaveLength(5);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await expect(pending).resolves.toMatchObject({ done: true });
  });

  it("asks the relay why only when the socket never opened", async () => {
    vi.useFakeTimers();
    const client = new FeedClient("https://relay.test");
    const ac = new AbortController();
    const gen = client.watch(FEED, KEY, { getSince: () => 0, signal: ac.signal });
    const pending = gen.next();
    await vi.advanceTimersByTimeAsync(0);

    FakeWebSocket.last().open();
    FakeWebSocket.last().drop(); // was open: an ordinary drop, no probe
    await vi.advanceTimersByTimeAsync(WS_RECONNECT_MIN_MS);
    expect(probe).not.toHaveBeenCalled();

    FakeWebSocket.last().drop(); // never opened: probe once
    await vi.advanceTimersByTimeAsync(0);
    expect(probe).toHaveBeenCalledTimes(1);
    expect(String(probe.mock.calls[0][0])).toBe(`https://relay.test/feeds/${FEED}/meta`);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await expect(pending).resolves.toMatchObject({ done: true });
  });

  it("stops for good when the relay does not know the channel (401)", async () => {
    vi.useFakeTimers();
    probe.mockImplementation(async () => new Response('{"error":"unauthorized"}', { status: 401 }));
    const client = new FeedClient("https://relay.test");
    const gen = client.watch(FEED, KEY, { getSince: () => 0, signal: new AbortController().signal });
    const pending = gen.next();
    const settled = expect(pending).rejects.toMatchObject({ status: 401, reason: "unauthorized" });
    await vi.advanceTimersByTimeAsync(0);
    FakeWebSocket.last().drop();
    await settled;
    await expect(pending).rejects.toBeInstanceOf(RelayError);

    // No reconnect, however long we wait: each one would be a counted failure.
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    expect(FakeWebSocket.instances).toHaveLength(1);
    expect(probe).toHaveBeenCalledTimes(1);
  });

  it("waits out a 429 instead of reconnecting on the normal backoff", async () => {
    vi.useFakeTimers();
    probe.mockImplementation(async () => new Response('{"error":"rate-limited"}', { status: 429 }));
    const client = new FeedClient("https://relay.test");
    const ac = new AbortController();
    const gen = client.watch(FEED, KEY, { getSince: () => 0, signal: ac.signal });
    const pending = gen.next();
    await vi.advanceTimersByTimeAsync(0);

    FakeWebSocket.last().drop();
    await vi.advanceTimersByTimeAsync(RELAY_THROTTLED_WAIT_MS - 1);
    expect(FakeWebSocket.instances).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(FakeWebSocket.instances).toHaveLength(2);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await expect(pending).resolves.toMatchObject({ done: true });
  });

  it("waits as long as the relay asks, and reports each change of state", async () => {
    vi.useFakeTimers();
    probe.mockImplementation(
      async () => new Response('{"error":"rate-limited","retry_after":300}', { status: 429 }),
    );
    const states: string[] = [];
    const client = new FeedClient("https://relay.test");
    const ac = new AbortController();
    const gen = client.watch(FEED, KEY, {
      getSince: () => 0,
      signal: ac.signal,
      onState: (s) => states.push(s),
    });
    const pending = gen.next();
    await vi.advanceTimersByTimeAsync(0);

    FakeWebSocket.last().drop(); // never opened: the relay is asked why
    await vi.advanceTimersByTimeAsync(0);
    expect(states).toEqual(["reconnecting", "throttled"]);
    await vi.advanceTimersByTimeAsync(300_000 - 1);
    expect(FakeWebSocket.instances).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(FakeWebSocket.instances).toHaveLength(2);

    FakeWebSocket.last().open();
    expect(states.at(-1)).toBe("live");
    FakeWebSocket.last().drop();
    await vi.advanceTimersByTimeAsync(0);
    expect(states.at(-1)).toBe("reconnecting");

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await expect(pending).resolves.toMatchObject({ done: true });
  });

  it("sends a ping every WS_PING_INTERVAL_MS while open", async () => {
    vi.useFakeTimers();
    const client = new FeedClient("https://relay.test");
    const ac = new AbortController();
    const gen = client.watch(FEED, KEY, { getSince: () => 0, signal: ac.signal });

    const pending = gen.next();
    await vi.advanceTimersByTimeAsync(0);
    const ws = FakeWebSocket.last();
    ws.open();
    await vi.advanceTimersByTimeAsync(WS_PING_INTERVAL_MS);
    expect(ws.sent).toEqual(["ping"]);
    await vi.advanceTimersByTimeAsync(WS_PING_INTERVAL_MS);
    expect(ws.sent).toEqual(["ping", "ping"]);

    ac.abort();
    await vi.advanceTimersByTimeAsync(0);
    await expect(pending).resolves.toMatchObject({ done: true });
    // The ping timer is torn down with the socket.
    await vi.advanceTimersByTimeAsync(WS_PING_INTERVAL_MS);
    expect(ws.sent).toHaveLength(2);
    expect(ws.closed).toBe(true);
  });

  it("aborting closes the socket and ends the generator", async () => {
    const client = new FeedClient("https://relay.test");
    const ac = new AbortController();
    const gen = client.watch(FEED, KEY, { getSince: () => 0, signal: ac.signal });

    const pending = gen.next();
    await Promise.resolve();
    const ws = FakeWebSocket.last();
    ws.open();
    ac.abort();
    await expect(pending).resolves.toMatchObject({ done: true });
    expect(ws.closed).toBe(true);
    expect(FakeWebSocket.instances).toHaveLength(1);
  });
});
