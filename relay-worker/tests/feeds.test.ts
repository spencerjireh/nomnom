import { env, runInDurableObject, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  BASE,
  feedStub,
  mintFeed,
  putSlot,
  randomBase64,
  randomFeedId,
  randomHex,
  randomMemberId,
  signedFeedRequest,
  signedHmacRequest,
} from "./helpers";

async function errorOf(res: Response): Promise<string> {
  return ((await res.json()) as { error: string }).error;
}

function mintBody(over: Record<string, unknown> = {}): string {
  return JSON.stringify({
    feed_id: randomFeedId(),
    auth_key: randomHex(32),
    member_card: {
      member_id: randomMemberId(),
      identity_pubkey: randomBase64(32),
      name: "d",
    },
    ...over,
  });
}

async function feedGet(feedId: string, sub: string): Promise<Response> {
  return SELF.fetch(await signedFeedRequest("GET", `/feeds/${feedId}${sub}`, feedId));
}

describe("health + auth", () => {
  it("GET /health needs no auth", async () => {
    const res = await SELF.fetch(`${BASE}/health`);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("ok");
  });

  it("rejects unauthenticated POST /feeds", async () => {
    const res = await SELF.fetch(`${BASE}/feeds`, { method: "POST" });
    expect(res.status).toBe(401);
  });

  it("rejects unauthenticated /feeds/:id/meta", async () => {
    const res = await SELF.fetch(`${BASE}/feeds/abcdefghij/meta`);
    expect(res.status).toBe(401);
  });
});

describe("GET /auth (relay-secret probe)", () => {
  it("returns 204 with a valid relay MAC", async () => {
    const res = await SELF.fetch(await signedHmacRequest("GET", "/auth"));
    expect(res.status).toBe(204);
  });

  it("401 bad-mac with the wrong secret", async () => {
    const res = await SELF.fetch(
      await signedHmacRequest("GET", "/auth", { secret: "nope" }),
    );
    expect(res.status).toBe(401);
    expect(((await res.json()) as { error: string }).error).toBe("bad-mac");
  });

  it("401 clock-skew with a stale timestamp", async () => {
    const res = await SELF.fetch(
      await signedHmacRequest("GET", "/auth", {
        tsOverride: Math.floor(Date.now() / 1000) - 600,
      }),
    );
    expect(res.status).toBe(401);
    expect(((await res.json()) as { error: string }).error).toBe("clock-skew");
  });

  it("405 on a non-GET method", async () => {
    const res = await SELF.fetch(await signedHmacRequest("POST", "/auth"));
    expect(res.status).toBe(405);
    expect(res.headers.get("Allow")).toContain("GET");
  });
});

describe("POST /feeds (mint)", () => {
  it("mints a feed and returns id + created_at", async () => {
    const minted = await mintFeed(SELF);
    expect(minted.feed_id).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(minted.created_at).toBeGreaterThan(1_700_000_000);
  });

  it("uses the feed id the client names; a second mint of it is 409", async () => {
    const feedId = randomFeedId();
    const first = await SELF.fetch(
      await signedHmacRequest("POST", "/feeds", { body: mintBody({ feed_id: feedId }) }),
    );
    expect(first.status).toBe(201);
    expect(((await first.json()) as { feed_id: string }).feed_id).toBe(feedId);
    const second = await SELF.fetch(
      await signedHmacRequest("POST", "/feeds", { body: mintBody({ feed_id: feedId }) }),
    );
    expect(second.status).toBe(409);
    expect(await errorOf(second)).toBe("feed-exists");
  });

  it("rejects a missing or malformed feed id", async () => {
    for (const feed_id of [undefined, "short", "x".repeat(23), "bad!chars-bad!chars-ba"]) {
      const res = await SELF.fetch(
        await signedHmacRequest("POST", "/feeds", { body: mintBody({ feed_id }) }),
      );
      expect(res.status).toBe(400);
      expect(await errorOf(res)).toBe("bad-feed-id");
    }
  });

  it("rejects a missing or malformed auth key", async () => {
    for (const auth_key of [undefined, "abc", "Z".repeat(64), "AB".repeat(32)]) {
      const res = await SELF.fetch(
        await signedHmacRequest("POST", "/feeds", { body: mintBody({ auth_key }) }),
      );
      expect(res.status).toBe(400);
      expect(await errorOf(res)).toBe("bad-auth-key");
    }
  });

  it("rejects malformed member_card", async () => {
    const req = await signedHmacRequest("POST", "/feeds", {
      body: mintBody({ member_card: { name: "x" } }),
    });
    const res = await SELF.fetch(req);
    expect(res.status).toBe(400);
  });

  it("rejects malformed JSON", async () => {
    const req = await signedHmacRequest("POST", "/feeds", { body: "not-json{" });
    const res = await SELF.fetch(req);
    expect(res.status).toBe(400);
  });

  it("413 on an oversized member card", async () => {
    const req = await signedHmacRequest("POST", "/feeds", {
      body: mintBody({
        member_card: {
          member_id: randomMemberId(),
          identity_pubkey: "x".repeat(5000),
          name: "big",
        },
      }),
    });
    const res = await SELF.fetch(req);
    expect(res.status).toBe(413);
  });
});

describe("GET /feeds/:id/meta", () => {
  it("returns meta after mint", async () => {
    const m = await mintFeed(SELF);
    const res = await feedGet(m.feed_id, "/meta");
    expect(res.status).toBe(200);
    const meta = (await res.json()) as { created_at: number; last_used_at: number };
    expect(meta.created_at).toBe(m.created_at);
    expect(meta.last_used_at).toBeGreaterThanOrEqual(m.created_at);
  });

  it("an unknown feed and a wrong key are the same 401", async () => {
    const unknown = await feedGet(randomFeedId(), "/meta");
    expect(unknown.status).toBe(401);
    const unknownBody = await unknown.text();

    const m = await mintFeed(SELF);
    // Signed with some other key but aimed at the real feed's path.
    const wrongKey = await SELF.fetch(
      await signedFeedRequest("GET", `/feeds/${m.feed_id}/meta`, randomFeedId()),
    );
    expect(wrongKey.status).toBe(401);
    expect(await wrongKey.text()).toBe(unknownBody);
    expect(JSON.parse(unknownBody)).toEqual({ error: "unauthorized" });
  });

  it("probing an unknown feed leaves no storage behind", async () => {
    const fakeId = randomFeedId();
    await feedGet(fakeId, "/meta");
    await runInDurableObject(feedStub(fakeId), async (_instance, state) => {
      const tables = state.storage.sql
        .exec("SELECT name FROM sqlite_master WHERE type='table' AND name='feed'")
        .toArray();
      expect(tables.length).toBe(0);
    });
  });
});

describe("members lifecycle", () => {
  it("lists creator in members after mint", async () => {
    const m = await mintFeed(SELF, { name: "device-1" });
    const res = await feedGet(m.feed_id, "/members");
    expect(res.status).toBe(200);
    const data = (await res.json()) as {
      members: { member_id: string; name: string; joined_at: number }[];
    };
    expect(data.members.length).toBe(1);
    expect(data.members[0].member_id).toBe(m.member_id);
    expect(data.members[0].name).toBe("device-1");
    expect(data.members[0].joined_at).toBe(m.created_at);
  });

  it("PUT adds a member, DELETE removes it", async () => {
    const m = await mintFeed(SELF);
    const newMemberId = randomMemberId();
    const card = {
      member_id: newMemberId,
      identity_pubkey: randomBase64(32),
      name: "device-2",
    };
    const putRes = await SELF.fetch(
      await signedFeedRequest(
        "PUT",
        `/feeds/${m.feed_id}/members/${newMemberId}`,
        m.feed_id,
        { body: JSON.stringify(card) },
      ),
    );
    expect(putRes.status).toBe(204);

    const data = (await (await feedGet(m.feed_id, "/members")).json()) as {
      members: { member_id: string }[];
    };
    expect(data.members.length).toBe(2);

    const delRes = await SELF.fetch(
      await signedFeedRequest(
        "DELETE",
        `/feeds/${m.feed_id}/members/${newMemberId}`,
        m.feed_id,
      ),
    );
    expect(delRes.status).toBe(204);

    const data2 = (await (await feedGet(m.feed_id, "/members")).json()) as {
      members: { member_id: string }[];
    };
    expect(data2.members.length).toBe(1);
  });

  it("rejects PUT with mismatched member_id in body", async () => {
    const m = await mintFeed(SELF);
    const newMemberId = randomMemberId();
    const card = {
      member_id: "different-from-url",
      identity_pubkey: randomBase64(32),
      name: "device-2",
    };
    const res = await SELF.fetch(
      await signedFeedRequest(
        "PUT",
        `/feeds/${m.feed_id}/members/${newMemberId}`,
        m.feed_id,
        { body: JSON.stringify(card) },
      ),
    );
    expect(res.status).toBe(400);
  });

  it("409 feed-full on the 65th member; re-PUT of an existing member still 204", async () => {
    const m = await mintFeed(SELF);
    const ids: string[] = [];
    for (let i = 0; i < 63; i++) {
      const id = randomMemberId();
      ids.push(id);
      const res = await SELF.fetch(
        await signedFeedRequest(
          "PUT",
          `/feeds/${m.feed_id}/members/${id}`,
          m.feed_id,
          {
            body: JSON.stringify({
              member_id: id,
              identity_pubkey: randomBase64(32),
              name: `d${i}`,
            }),
          },
        ),
      );
      expect(res.status).toBe(204);
    }
    const extra = randomMemberId();
    const full = await SELF.fetch(
      await signedFeedRequest(
        "PUT",
        `/feeds/${m.feed_id}/members/${extra}`,
        m.feed_id,
        {
          body: JSON.stringify({
            member_id: extra,
            identity_pubkey: randomBase64(32),
            name: "one-too-many",
          }),
        },
      ),
    );
    expect(full.status).toBe(409);
    expect(((await full.json()) as { error: string }).error).toBe("feed-full");

    const rePut = await SELF.fetch(
      await signedFeedRequest(
        "PUT",
        `/feeds/${m.feed_id}/members/${ids[0]}`,
        m.feed_id,
        {
          body: JSON.stringify({
            member_id: ids[0],
            identity_pubkey: randomBase64(32),
            name: "renamed",
          }),
        },
      ),
    );
    expect(rePut.status).toBe(204);
  });

  it("wakes an in-flight members long-poll on a card update", async () => {
    const pubkey = randomBase64(32);
    const m = await mintFeed(SELF, { name: "old-name", identityPubkey: pubkey });
    // Anchor `since` at the creator's join second so the creator is not "fresh"
    // and the long-poll blocks instead of returning immediately.
    const since = m.created_at;
    const pollPromise = SELF.fetch(
      await signedFeedRequest(
        "GET",
        `/feeds/${m.feed_id}/members?since=${since}&wait=8000`,
        m.feed_id,
      ),
    );

    // Let the poll begin and cross a second boundary so the bumped joined_at
    // is strictly greater than `since`.
    await new Promise((r) => setTimeout(r, 1500));
    const renameRes = await SELF.fetch(
      await signedFeedRequest(
        "PUT",
        `/feeds/${m.feed_id}/members/${m.member_id}`,
        m.feed_id,
        {
          body: JSON.stringify({
            member_id: m.member_id,
            identity_pubkey: pubkey,
            name: "new-name",
          }),
        },
      ),
    );
    expect(renameRes.status).toBe(204);

    const res = await pollPromise;
    expect(res.status).toBe(200);
    const data = (await res.json()) as {
      members: { member_id: string; name: string }[];
      fresh: { member_id: string; name: string }[];
    };
    const creator = data.members.find((x) => x.member_id === m.member_id);
    expect(creator?.name).toBe("new-name");
    expect(data.fresh.some((x) => x.name === "new-name")).toBe(true);
  });
});

describe("slot lifecycle (multi-party broadcast)", () => {
  it("PUT then GET returns body and does NOT delete (broadcast)", async () => {
    const m = await mintFeed(SELF);
    expect((await putSlot(m.feed_id, "slot-abc", "hello feed")).status).toBe(204);

    const get1 = await feedGet(m.feed_id, "/slots/slot-abc");
    expect(get1.status).toBe(200);
    expect(await get1.text()).toBe("hello feed");

    const get2 = await feedGet(m.feed_id, "/slots/slot-abc");
    expect(get2.status).toBe(200);
    expect(await get2.text()).toBe("hello feed");
  });

  it("409 on duplicate slot id", async () => {
    const m = await mintFeed(SELF);
    expect((await putSlot(m.feed_id, "dup", "first")).status).toBe(204);
    expect((await putSlot(m.feed_id, "dup", "second")).status).toBe(409);
  });

  it("concurrent PUTs to one slot id yield exactly one 204 and one 409", async () => {
    const m = await mintFeed(SELF);
    const statuses = (
      await Promise.all([putSlot(m.feed_id, "race"), putSlot(m.feed_id, "race")])
    )
      .map((r) => r.status)
      .sort();
    // The DO's synchronous pre-check guarantees the loser gets 409 before it
    // touches R2, not a silent overwrite or a deleted winner.
    expect(statuses).toEqual([204, 409]);
  });

  it("rejects a malformed slot id with 400", async () => {
    const m = await mintFeed(SELF);
    const res = await feedGet(m.feed_id, "/slots/bad!id");
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe("bad-slot-id");
  });

  it("lists slots since a seq cursor, in order", async () => {
    const m = await mintFeed(SELF);
    for (const id of ["a", "b", "c"]) await putSlot(m.feed_id, id);
    const res = await feedGet(m.feed_id, "/slots?since=0");
    expect(res.status).toBe(200);
    const data = (await res.json()) as {
      slots: { seq: number; slot_id: string; created_at: number }[];
    };
    expect(data.slots.map((s) => s.slot_id)).toEqual(["a", "b", "c"]);
    expect(data.slots.map((s) => s.seq)).toEqual([1, 2, 3]);

    const tail = (await (await feedGet(m.feed_id, "/slots?since=2")).json()) as {
      slots: { slot_id: string }[];
    };
    expect(tail.slots.map((s) => s.slot_id)).toEqual(["c"]);
  });

  it("slots long-poll returns [] at the deadline", async () => {
    const m = await mintFeed(SELF);
    const t0 = Date.now();
    const res = await feedGet(m.feed_id, "/slots?since=0&wait=300");
    expect(res.status).toBe(200);
    expect(((await res.json()) as { slots: unknown[] }).slots).toEqual([]);
    expect(Date.now() - t0).toBeGreaterThanOrEqual(250);
  });

  it("slots long-poll wakes on a new post", async () => {
    const m = await mintFeed(SELF);
    const t0 = Date.now();
    const pending = feedGet(m.feed_id, "/slots?since=0&wait=8000");
    await new Promise((r) => setTimeout(r, 200));
    expect((await putSlot(m.feed_id, "late")).status).toBe(204);
    const res = await pending;
    const data = (await res.json()) as { slots: { slot_id: string }[] };
    expect(data.slots.map((s) => s.slot_id)).toEqual(["late"]);
    expect(Date.now() - t0).toBeLessThan(2000);
  });

  it("GET /slots/:id is 401 on a never-minted feed", async () => {
    const res = await feedGet(randomFeedId(), "/slots/anything");
    expect(res.status).toBe(401);
  });

  it("pages with limit and more", async () => {
    const m = await mintFeed(SELF);
    for (const id of ["a", "b", "c"]) await putSlot(m.feed_id, id);
    type Page = { slots: { slot_id: string; seq: number }[]; more: boolean };
    const one = (await (await feedGet(m.feed_id, "/slots?since=0&limit=2")).json()) as Page;
    expect(one.slots.map((s) => s.slot_id)).toEqual(["a", "b"]);
    expect(one.more).toBe(true);
    const two = (await (
      await feedGet(m.feed_id, `/slots?since=${one.slots[1].seq}&limit=2`)
    ).json()) as Page;
    expect(two.slots.map((s) => s.slot_id)).toEqual(["c"]);
    expect(two.more).toBe(false);
  });

  it("posts are kept: nothing schedules an expiry alarm", async () => {
    const m = await mintFeed(SELF);
    await putSlot(m.feed_id, "forever");
    await runInDurableObject(feedStub(m.feed_id), async (_instance, state) => {
      expect(await state.storage.getAlarm()).toBeNull();
    });
  });

  it("DELETE /slots/:id removes the row and the blob, then 404s", async () => {
    const m = await mintFeed(SELF);
    await putSlot(m.feed_id, "keep");
    await putSlot(m.feed_id, "gone");
    const key = `feeds/${m.feed_id}/slots/gone`;
    expect(await env.BUCKET.head(key)).not.toBeNull();

    const del = await SELF.fetch(
      await signedFeedRequest("DELETE", `/feeds/${m.feed_id}/slots/gone`, m.feed_id),
    );
    expect(del.status).toBe(204);
    expect(await env.BUCKET.head(key)).toBeNull();

    const again = await SELF.fetch(
      await signedFeedRequest("DELETE", `/feeds/${m.feed_id}/slots/gone`, m.feed_id),
    );
    expect(again.status).toBe(404);
    expect((await feedGet(m.feed_id, "/slots/gone")).status).toBe(404);

    // The row stays as a tombstone, restamped, so a device that already saw
    // the post (cursor at 2) still hears that it went.
    const list = (await (await feedGet(m.feed_id, "/slots?since=2")).json()) as {
      slots: { slot_id: string; seq: number; deleted: number; size: number }[];
    };
    expect(list.slots).toMatchObject([{ slot_id: "gone", seq: 3, deleted: 1, size: 0 }]);
    // A tombstone keeps its id: the slot cannot be reused.
    expect((await putSlot(m.feed_id, "gone")).status).toBe(409);
  });
});

describe("close", () => {
  it("DELETE /feeds/:id purges rows, blobs, and DO storage", async () => {
    const m = await mintFeed(SELF);
    await putSlot(m.feed_id, "zzz");
    const key = `feeds/${m.feed_id}/slots/zzz`;
    expect(await env.BUCKET.head(key)).not.toBeNull();

    const delRes = await SELF.fetch(
      await signedFeedRequest("DELETE", `/feeds/${m.feed_id}`, m.feed_id),
    );
    expect(delRes.status).toBe(204);

    // Gone means unknown, and unknown is indistinguishable from a bad key.
    expect((await feedGet(m.feed_id, "/meta")).status).toBe(401);
    expect(await env.BUCKET.head(key)).toBeNull();
    await runInDurableObject(feedStub(m.feed_id), async (_instance, state) => {
      const tables = state.storage.sql
        .exec("SELECT name FROM sqlite_master WHERE type='table' AND name='feed'")
        .toArray();
      expect(tables.length).toBe(0);
      expect(await state.storage.getAlarm()).toBeNull();
    });
  });

  it("DELETE /feeds/:id is 401 on an absent feed", async () => {
    const fakeId = randomFeedId();
    const delRes = await SELF.fetch(
      await signedFeedRequest("DELETE", `/feeds/${fakeId}`, fakeId),
    );
    expect(delRes.status).toBe(401);
  });
});

describe("malformed ids + removed routes", () => {
  it("rejects a malformed feed id with 400 (before auth)", async () => {
    // The feed-id grammar check runs before signature verification, so no
    // auth header is needed to exercise it.
    const res = await SELF.fetch(`${BASE}/feeds/x/meta`);
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe("bad-feed-id");
  });

  it("legacy /slots/* is gone", async () => {
    const res = await SELF.fetch(await signedHmacRequest("GET", "/slots/whatever"));
    expect(res.status).toBe(404);
  });

  it("/feeds/:id/extend and /stream are gone", async () => {
    const m = await mintFeed(SELF);
    const ext = await SELF.fetch(
      await signedFeedRequest("POST", `/feeds/${m.feed_id}/extend`, m.feed_id, {
        body: "{}",
      }),
    );
    expect(ext.status).toBe(404);
    expect((await feedGet(m.feed_id, "/stream")).status).toBe(404);
  });
});

// ---------- the feed row store: edit, pin, attachments, quota, migration ----------

type Row = {
  seq: number;
  slot_id: string;
  size: number;
  rev: number;
  pinned: number;
  deleted: number;
};

async function rowsSince(feedId: string, since = 0): Promise<Row[]> {
  const res = await feedGet(feedId, `/slots?since=${since}`);
  return ((await res.json()) as { slots: Row[] }).slots;
}

async function put(feedId: string, sub: string, body: string | Uint8Array): Promise<Response> {
  const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
  return SELF.fetch(
    await signedFeedRequest("PUT", `/feeds/${feedId}${sub}`, feedId, {
      body: bytes,
      contentLength: bytes.byteLength,
    }),
  );
}

async function send(method: string, feedId: string, sub: string): Promise<Response> {
  return SELF.fetch(await signedFeedRequest(method, `/feeds/${feedId}${sub}`, feedId));
}

describe("editing a post (revisions)", () => {
  it("PUT rev/2 replaces the body, restamps the row, and drops rev 1", async () => {
    const m = await mintFeed(SELF);
    await putSlot(m.feed_id, "note", "first");
    await putSlot(m.feed_id, "other", "x");
    expect((await put(m.feed_id, "/slots/note/rev/2", "second!")).status).toBe(204);

    expect(await (await feedGet(m.feed_id, "/slots/note/rev/2")).text()).toBe("second!");
    expect((await feedGet(m.feed_id, "/slots/note")).status).toBe(404);
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/slots/note`)).toBeNull();

    // The edited row moves to the head of the change order.
    const rows = await rowsSince(m.feed_id);
    expect(rows.map((r) => [r.slot_id, r.seq, r.rev, r.size])).toEqual([
      ["other", 2, 1, 1],
      ["note", 3, 2, 7],
    ]);
  });

  it("409 rev-conflict unless the revision is exactly current + 1", async () => {
    const m = await mintFeed(SELF);
    await putSlot(m.feed_id, "note", "first");
    for (const n of [1, 3]) {
      const res = await put(m.feed_id, `/slots/note/rev/${n}`, "nope");
      expect(res.status).toBe(409);
      expect(await errorOf(res)).toBe("rev-conflict");
    }
    expect((await put(m.feed_id, "/slots/note/rev/2", "yes")).status).toBe(204);
    // A second device still holding rev 1 loses, and can tell why.
    const stale = await put(m.feed_id, "/slots/note/rev/2", "late");
    expect(stale.status).toBe(409);
    expect(await (await feedGet(m.feed_id, "/slots/note/rev/2")).text()).toBe("yes");
  });

  it("404 for a post that does not exist or was deleted; 404 for rev 0", async () => {
    const m = await mintFeed(SELF);
    expect((await put(m.feed_id, "/slots/ghost/rev/2", "x")).status).toBe(404);
    await putSlot(m.feed_id, "gone");
    await send("DELETE", m.feed_id, "/slots/gone");
    expect((await put(m.feed_id, "/slots/gone/rev/2", "x")).status).toBe(404);
    expect((await put(m.feed_id, "/slots/gone/rev/0", "x")).status).toBe(404);
  });
});

describe("pinning", () => {
  it("PUT and DELETE /pin flip the flag and restamp the row; repeats are silent", async () => {
    const m = await mintFeed(SELF);
    await putSlot(m.feed_id, "a");
    expect((await send("PUT", m.feed_id, "/slots/a/pin")).status).toBe(204);
    expect(await rowsSince(m.feed_id)).toMatchObject([{ slot_id: "a", seq: 2, pinned: 1 }]);
    // Already pinned: no new change number.
    expect((await send("PUT", m.feed_id, "/slots/a/pin")).status).toBe(204);
    expect((await rowsSince(m.feed_id))[0].seq).toBe(2);
    expect((await send("DELETE", m.feed_id, "/slots/a/pin")).status).toBe(204);
    expect(await rowsSince(m.feed_id)).toMatchObject([{ slot_id: "a", seq: 3, pinned: 0 }]);
  });

  it("404 on a missing or deleted post", async () => {
    const m = await mintFeed(SELF);
    expect((await send("PUT", m.feed_id, "/slots/nope/pin")).status).toBe(404);
    await putSlot(m.feed_id, "gone");
    await send("DELETE", m.feed_id, "/slots/gone");
    expect((await send("PUT", m.feed_id, "/slots/gone/pin")).status).toBe(404);
  });
});

describe("attachment blobs", () => {
  it("a blob uploads before its post, reads back, and is 409 on repeat", async () => {
    const m = await mintFeed(SELF);
    expect((await put(m.feed_id, "/slots/p1/blobs/b1", "attachment")).status).toBe(204);
    expect(await (await feedGet(m.feed_id, "/slots/p1/blobs/b1")).text()).toBe("attachment");
    const again = await put(m.feed_id, "/slots/p1/blobs/b1", "other");
    expect(again.status).toBe(409);
    expect(await errorOf(again)).toBe("blob-exists");
    // Uploading a blob is not a feed change: nothing to list yet.
    expect(await rowsSince(m.feed_id)).toEqual([]);
    expect((await feedGet(m.feed_id, "/slots/p1/blobs/none")).status).toBe(404);
    expect((await put(m.feed_id, "/slots/p1/blobs/bad!id", "x")).status).toBe(400);
  });

  it("deleting the post deletes its blobs", async () => {
    const m = await mintFeed(SELF);
    await put(m.feed_id, "/slots/p1/blobs/b1", "one");
    await put(m.feed_id, "/slots/p1/blobs/b2", "two");
    await putSlot(m.feed_id, "p1");
    expect((await send("DELETE", m.feed_id, "/slots/p1")).status).toBe(204);
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/blobs/p1/b1`)).toBeNull();
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/blobs/p1/b2`)).toBeNull();
    expect((await feedGet(m.feed_id, "/slots/p1/blobs/b1")).status).toBe(404);
    // And nothing can be attached to a tombstone.
    expect((await put(m.feed_id, "/slots/p1/blobs/b3", "x")).status).toBe(404);
  });

  it("the alarm collects a blob whose post never arrived, once it is a day old", async () => {
    const m = await mintFeed(SELF);
    await put(m.feed_id, "/slots/orphan/blobs/b1", "lost");
    await put(m.feed_id, "/slots/kept/blobs/b1", "held");
    await putSlot(m.feed_id, "kept");
    const stub = feedStub(m.feed_id);
    await runInDurableObject(stub, async (instance, state) => {
      expect(await state.storage.getAlarm()).not.toBeNull();
      // Young orphans survive a sweep.
      await instance.alarm();
      expect(await env.BUCKET.head(`feeds/${m.feed_id}/blobs/orphan/b1`)).not.toBeNull();
      state.storage.sql.exec("UPDATE blobs SET created_at = created_at - 90000");
      await instance.alarm();
    });
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/blobs/orphan/b1`)).toBeNull();
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/blobs/kept/b1`)).not.toBeNull();
    const meta = (await (await feedGet(m.feed_id, "/meta")).json()) as { used: number };
    expect(meta.used).toBe(4 + 1); // "held" + the post body "p"
  });

  it("closing the feed removes blobs and edited bodies too", async () => {
    const m = await mintFeed(SELF);
    await put(m.feed_id, "/slots/p1/blobs/b1", "one");
    await putSlot(m.feed_id, "p1");
    await put(m.feed_id, "/slots/p1/rev/2", "edited");
    expect((await send("DELETE", m.feed_id, "")).status).toBe(204);
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/blobs/p1/b1`)).toBeNull();
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/slots/p1.r2`)).toBeNull();
  });
});

describe("quota", () => {
  // vitest.config.ts sets FEED_QUOTA_BYTES to 65536 for every test feed.
  it("meta reports used and quota; used follows posts, edits, blobs and deletes", async () => {
    const m = await mintFeed(SELF);
    const used = async (): Promise<number> =>
      ((await (await feedGet(m.feed_id, "/meta")).json()) as { used: number }).used;
    const meta = (await (await feedGet(m.feed_id, "/meta")).json()) as {
      used: number;
      quota: number;
    };
    expect(meta).toMatchObject({ used: 0, quota: 65536 });
    await putSlot(m.feed_id, "a", "x".repeat(100));
    await put(m.feed_id, "/slots/a/blobs/b", "y".repeat(50));
    expect(await used()).toBe(150);
    await put(m.feed_id, "/slots/a/rev/2", "z".repeat(10));
    expect(await used()).toBe(60);
    await send("DELETE", m.feed_id, "/slots/a");
    expect(await used()).toBe(0);
  });

  it("507 quota-exceeded once the feed is full; deleting makes room", async () => {
    const m = await mintFeed(SELF);
    const big = new Uint8Array(40_000);
    expect((await put(m.feed_id, "/slots/one", big)).status).toBe(204);
    const over = await put(m.feed_id, "/slots/two", big);
    expect(over.status).toBe(507);
    expect(await errorOf(over)).toBe("quota-exceeded");
    expect((await put(m.feed_id, "/slots/x/blobs/b", big)).status).toBe(507);
    // Nothing was written for the refused uploads.
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/slots/two`)).toBeNull();
    // An edit is charged only for its growth.
    expect((await put(m.feed_id, "/slots/one/rev/2", new Uint8Array(60_000))).status).toBe(204);
    expect((await put(m.feed_id, "/slots/one/rev/3", new Uint8Array(70_000))).status).toBe(507);
    await send("DELETE", m.feed_id, "/slots/one");
    expect((await put(m.feed_id, "/slots/two", big)).status).toBe(204);
  });
});

describe("schema migration", () => {
  it("a schema-1 feed is upgraded in place on wake, keeping posts and cursors", async () => {
    const m = await mintFeed(SELF);
    const stub = feedStub(m.feed_id);
    // Rebuild the object's tables as the previous release left them: an
    // append-only AUTOINCREMENT index whose top post (seq 3) was deleted.
    await runInDurableObject(stub, async (_instance, state) => {
      const sql = state.storage.sql;
      sql.exec("DROP TABLE posts");
      sql.exec("DROP TABLE blobs");
      sql.exec(
        `CREATE TABLE posts (
           seq INTEGER PRIMARY KEY AUTOINCREMENT,
           slot_id TEXT NOT NULL UNIQUE,
           created_at INTEGER NOT NULL,
           size INTEGER NOT NULL
         )`,
      );
      for (const id of ["old-a", "old-b", "old-c"]) {
        sql.exec("INSERT INTO posts (slot_id, created_at, size) VALUES (?, 1700000000, 5)", id);
      }
      sql.exec("DELETE FROM posts WHERE slot_id = 'old-c'");
      sql.exec("ALTER TABLE feed DROP COLUMN seq");
      sql.exec("UPDATE feed SET schema = 1");
      await env.BUCKET.put(`feeds/${m.feed_id}/slots/old-a`, "hello");
      // Next request constructs a fresh instance, which is what migrates.
      state.abort("simulate eviction");
    }).catch(() => undefined);

    const rows = await rowsSince(m.feed_id);
    expect(rows.map((r) => [r.slot_id, r.seq, r.rev, r.pinned, r.deleted, r.size])).toEqual([
      ["old-a", 1, 1, 0, 0, 5],
      ["old-b", 2, 1, 0, 0, 5],
    ]);
    expect(await (await feedGet(m.feed_id, "/slots/old-a")).text()).toBe("hello");
    const meta = (await (await feedGet(m.feed_id, "/meta")).json()) as { used: number };
    expect(meta.used).toBe(10);
    // New changes number from above every seq ever issued.
    await putSlot(m.feed_id, "new");
    const fresh = (await rowsSince(m.feed_id, 2)).map((r) => [r.slot_id, r.seq]);
    expect(fresh.length).toBe(1);
    expect(fresh[0][0]).toBe("new");
    expect(fresh[0][1]).toBeGreaterThanOrEqual(3);
    await runInDurableObject(feedStub(m.feed_id), async (_i, state) => {
      const row = state.storage.sql.exec("SELECT schema FROM feed").one();
      expect(row.schema).toBe(2);
    });
  });
});
