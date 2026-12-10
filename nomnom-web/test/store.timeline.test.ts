// Store-level coverage for the single-channel shell: timeline append / patch,
// channel set/patch/leave persistence, the auto_save toggle, re-pair clearing
// the timeline, and the tolerant channel loader (incl. legacy-feeds migration).
// Crypto and relay calls are out of scope — those live in test/feeds.vectors.test.ts.

import { beforeEach, describe, expect, it } from "vitest";
import type { Feed, TimelineEntry } from "../src/types";

class MemoryStorage {
  private store = new Map<string, string>();
  get length(): number {
    return this.store.size;
  }
  clear(): void {
    this.store.clear();
  }
  getItem(key: string): string | null {
    return this.store.has(key) ? this.store.get(key)! : null;
  }
  key(i: number): string | null {
    return Array.from(this.store.keys())[i] ?? null;
  }
  removeItem(key: string): void {
    this.store.delete(key);
  }
  setItem(key: string, value: string): void {
    this.store.set(key, value);
  }
}

let store: typeof import("../src/state/store");
let persistence: typeof import("../src/state/persistence").persistence;

beforeEach(async () => {
  (globalThis as unknown as { localStorage: MemoryStorage }).localStorage = new MemoryStorage();
  // Re-import so each test starts with a fresh zustand store backed by the
  // fresh memory storage. Vitest caches modules per-file, so we reset cache.
  const { vi } = await import("vitest");
  vi.resetModules();
  store = await import("../src/state/store");
  persistence = (await import("../src/state/persistence")).persistence;
});

function makeFeed(name: string, overrides: Partial<Feed> = {}): Feed {
  return {
    name,
    feed_id: `id-${name}`,
    relay_url: "https://r.example",
    auth_key: "11".repeat(32),
    feed_key: "22".repeat(32),
    joined_at: 1_700_000_000,
    member_id: `me-${name}`,
    members_cache: [],
    last_seq: 0,
    auto_save: false,
    ...overrides,
  };
}

function entry(id: string, overrides: Partial<TimelineEntry> = {}): TimelineEntry {
  return {
    id,
    kind: "receive",
    name: "x.txt",
    bytes: 10,
    at: 1_700_000_000_000,
    status: "held",
    peerName: "alice",
    ...overrides,
  };
}

describe("timeline actions", () => {
  it("appends entries newest-first and patches by id", () => {
    const s = store.useStore.getState();
    s.setChannel(makeFeed("channel"));
    s.appendTimeline(entry("e1", { at: 1 }));
    s.appendTimeline(entry("e2", { at: 2 }));

    const rows = store.useStore.getState().timeline;
    expect(rows.map((r) => r.id)).toEqual(["e2", "e1"]);

    s.patchTimelineEntry("e1", { status: "saved", body: undefined });
    expect(store.useStore.getState().timeline.find((r) => r.id === "e1")?.status).toBe("saved");
  });

  it("rebuildTimeline replaces relay-derived rows (idempotent rebuild)", () => {
    const s = store.useStore.getState();
    s.setChannel(makeFeed("channel"));
    s.appendTimeline(entry("stale"));

    const rebuilt = [entry("r2", { at: 2 }), entry("r1", { at: 1 })];
    s.rebuildTimeline(rebuilt);
    expect(store.useStore.getState().timeline.map((r) => r.id)).toEqual(["r2", "r1"]);

    // Running it again with the same rows is a no-op in effect (no duplication).
    s.rebuildTimeline(rebuilt);
    expect(store.useStore.getState().timeline.map((r) => r.id)).toEqual(["r2", "r1"]);
  });

  it("rebuildTimeline preserves a concurrent in-flight send but drops failed/received rows", () => {
    const s = store.useStore.getState();
    s.setChannel(makeFeed("channel"));
    // A user send started while the async history sweep was in flight.
    s.appendTimeline(entry("sending", { kind: "send", status: "in_flight", peerName: undefined }));
    // A failed send is NOT kept: if it committed the rebuild reconstructs it as
    // served (keeping it would duplicate); if not, the post is genuinely absent.
    s.appendTimeline(entry("bad", { kind: "send", status: "failed", peerName: undefined }));
    // A received row the rebuild WILL reconstruct — safe to drop.
    s.appendTimeline(entry("old-received"));

    const rebuilt = [entry("r2", { at: 2 }), entry("r1", { at: 1 })];
    s.rebuildTimeline(rebuilt);

    const ids = store.useStore.getState().timeline.map((r) => r.id);
    // Only the in-flight send survives (above the rebuilt history).
    expect(ids).toEqual(["sending", "r2", "r1"]);
  });

  it("removes an entry by id and leaves the rest", () => {
    const s = store.useStore.getState();
    s.setChannel(makeFeed("channel"));
    s.appendTimeline(entry("e1"));
    s.appendTimeline(entry("e2"));

    s.removeTimelineEntry("e1");
    expect(store.useStore.getState().timeline.map((r) => r.id)).toEqual(["e2"]);

    s.removeTimelineEntry("nope"); // unknown id is a no-op
    expect(store.useStore.getState().timeline).toHaveLength(1);
  });

  it("removes every row backed by a relay post, leaving rows without a slot_id", () => {
    const s = store.useStore.getState();
    s.setChannel(makeFeed("channel"));
    s.appendTimeline(entry("sent", { kind: "send", status: "served", slot_id: "slot-a" }));
    s.appendTimeline(entry("recv", { kind: "receive", status: "held", slot_id: "slot-a" }));
    s.appendTimeline(entry("other", { kind: "receive", status: "held", slot_id: "slot-b" }));
    s.appendTimeline(entry("local", { kind: "send", status: "in_flight" }));

    s.removeTimelineEntryBySlot("slot-a");
    expect(store.useStore.getState().timeline.map((r) => r.id)).toEqual(["local", "other"]);

    s.removeTimelineEntryBySlot("nope"); // unknown slot is a no-op
    expect(store.useStore.getState().timeline).toHaveLength(2);
  });
});

describe("channel set/patch/leave", () => {
  it("setChannel stores and persists the channel", () => {
    const s = store.useStore.getState();
    s.setChannel(makeFeed("channel"));
    expect(store.useStore.getState().channel?.feed_id).toBe("id-channel");
    expect(persistence.loadChannel()?.feed_id).toBe("id-channel");
  });

  it("re-pairing to a different channel clears the timeline", () => {
    const s = store.useStore.getState();
    s.setChannel(makeFeed("channel"));
    s.appendTimeline(entry("e1"));
    expect(store.useStore.getState().timeline).toHaveLength(1);

    s.setChannel(makeFeed("channel", { feed_id: "id-other" }));
    expect(store.useStore.getState().timeline).toHaveLength(0);
  });

  it("leaveChannel clears the channel, timeline, and persistence", () => {
    const s = store.useStore.getState();
    s.setChannel(makeFeed("channel"));
    s.appendTimeline(entry("e1"));

    s.leaveChannel();
    const after = store.useStore.getState();
    expect(after.channel).toBeNull();
    expect(after.timeline).toHaveLength(0);
    expect(persistence.loadChannel()).toBeNull();
  });

  it("setAutoSave flips the flag and persists", () => {
    const s = store.useStore.getState();
    s.setChannel(makeFeed("channel", { auto_save: false }));
    s.setAutoSave(true);

    expect(store.useStore.getState().channel?.auto_save).toBe(true);
    expect(persistence.loadChannel()?.auto_save).toBe(true);
  });
});

describe("hydrate", () => {
  it("seeds the channel from persistence", () => {
    persistence.saveChannel(makeFeed("channel"));
    persistence.saveIdentity({
      device_id: "00",
      name: "web-guest",
      sig_priv: "00".repeat(32),
      sig_pub: "00".repeat(32),
    });

    store.useStore.getState().hydrate();
    expect(store.useStore.getState().channel?.feed_id).toBe("id-channel");
  });
});

describe("persistence migration", () => {
  it("loads a channel without auto_save and defaults the flag to false", () => {
    localStorage.setItem(
      "nomnom:channel",
      JSON.stringify({
        name: "channel",
        feed_id: "id",
        relay_url: "https://r.example",
        auth_key: "11".repeat(32),
        feed_key: "22".repeat(32),
        joined_at: 1,
        member_id: "me",
        members_cache: [],
        last_seq: 0,
        // no auto_save
      }),
    );

    const ch = persistence.loadChannel();
    expect(ch?.auto_save).toBe(false);
  });

  it("rejects a channel persisted by the pre-seq protocol (no last_seq)", () => {
    // Such a channel points at a feed the relay no longer has; loading it
    // would only spin the socket backoff. Dropping it lands on the bootstrap
    // pane, where re-joining is one paste.
    localStorage.setItem(
      "nomnom:channel",
      JSON.stringify({
        name: "channel",
        feed_id: "id",
        feed_token: "tok",
        url: "https://r.example/f/tok",
        expires_at: 4_000_000_000,
        joined_at: 1,
        member_id: "me",
        members_cache: [],
        last_post_ts: 12345,
        auto_save: false,
      }),
    );
    expect(persistence.loadChannel()).toBeNull();
  });

  it("does not resurrect a feed from a legacy nomnom:feeds array", () => {
    localStorage.setItem(
      "nomnom:feeds",
      JSON.stringify({
        default: "home",
        feeds: [
          {
            name: "home",
            feed_id: "legacy-id",
            feed_token: "tok",
            url: "https://r.example/f/tok",
            joined_at: 1,
            member_id: "me",
            members_cache: [],
            last_seq: 0,
            auto_save: true,
          },
        ],
      }),
    );
    expect(persistence.loadChannel()).toBeNull();
  });

  it("round-trips a channel with auto_save=true through save+load", () => {
    persistence.saveChannel(makeFeed("channel", { auto_save: true }));
    expect(persistence.loadChannel()?.auto_save).toBe(true);
  });
});

describe("rail collapsed preference", () => {
  it("defaults to false, round-trips, and is wiped by reset", () => {
    expect(persistence.loadRailCollapsed()).toBe(false);

    persistence.saveRailCollapsed(true);
    expect(persistence.loadRailCollapsed()).toBe(true);

    persistence.reset();
    expect(persistence.loadRailCollapsed()).toBe(false);
  });
});

describe("channel persistence shape", () => {
  it("round-trips a password-derived channel", () => {
    persistence.saveChannel(makeFeed("channel"));
    expect(persistence.loadChannel()).toEqual(makeFeed("channel"));
  });

  it("ignores a pre-password (URL token) channel so the user is asked to join", () => {
    localStorage.setItem(
      "nomnom:channel",
      JSON.stringify({
        name: "channel",
        feed_id: "testfeedtoken00",
        feed_token: "testfeedtoken00",
        url: "https://r.example/f/testfeedtoken00",
        joined_at: 1,
        member_id: "me",
        members_cache: [],
        last_seq: 0,
      }),
    );
    expect(persistence.loadChannel()).toBeNull();
  });

  it("ignores a channel whose keys are not 32 bytes of hex", () => {
    localStorage.setItem(
      "nomnom:channel",
      JSON.stringify({ ...makeFeed("channel"), feed_key: "abcd" }),
    );
    expect(persistence.loadChannel()).toBeNull();
  });
});

describe("channel error banner state", () => {
  it("is cleared by leaving and by re-pairing to a different channel", () => {
    const s = store.useStore.getState();
    s.setChannel(makeFeed("channel"));
    s.setChannelError("the relay no longer has this channel.");
    expect(store.useStore.getState().channelError).not.toBeNull();

    s.setChannel(makeFeed("channel", { feed_id: "id-other" }));
    expect(store.useStore.getState().channelError).toBeNull();

    s.setChannelError("again");
    s.leaveChannel();
    expect(store.useStore.getState().channelError).toBeNull();
  });
});
