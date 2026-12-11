// What the relay does when something goes wrong: a store fails half way, a
// request is tampered with, or two writers collide.

import { env, runDurableObjectAlarm, runInDurableObject, SELF } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ipv6Prefix64 } from "../src/authn";
import {
  BASE,
  feedStub,
  mintFeed,
  putPost,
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

function send(method: string, feedId: string, sub: string, body?: string): Promise<Response> {
  return signedFeedRequest(method, `/feeds/${feedId}${sub}`, feedId, { body }).then((r) =>
    SELF.fetch(r),
  );
}

async function tableCount(feedId: string, table: string): Promise<number> {
  return runInDurableObject(feedStub(feedId), async (_i, state) =>
    state.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM ${table}`).one().n,
  );
}

// Make every R2 delete fail until the returned function is called.
function breakR2Delete(): () => void {
  const spy = vi.spyOn(env.BUCKET, "delete").mockRejectedValue(new Error("r2 down"));
  return () => spy.mockRestore();
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe("an upload that died before its row was written", () => {
  it("a retry of the same post id succeeds and replaces the leftover object", async () => {
    const m = await mintFeed(SELF);
    const key = `feeds/${m.feed_id}/posts/p1`;
    await env.BUCKET.put(key, "leftover from a crashed attempt");
    expect((await putPost(m.feed_id, "p1", "real")).status).toBe(204);
    expect(await (await env.BUCKET.get(key))!.text()).toBe("real");
    expect(await (await send("GET", m.feed_id, "/posts/p1")).text()).toBe("real");
  });

  it("the same holds for an attachment", async () => {
    const m = await mintFeed(SELF);
    await env.BUCKET.put(`feeds/${m.feed_id}/blobs/p1/b1`, "leftover");
    expect((await send("PUT", m.feed_id, "/posts/p1/blobs/b1", "real")).status).toBe(204);
    expect(await (await send("GET", m.feed_id, "/posts/p1/blobs/b1")).text()).toBe("real");
  });

  it("an object with no row is never served", async () => {
    const m = await mintFeed(SELF);
    await env.BUCKET.put(`feeds/${m.feed_id}/posts/ghost`, "x");
    expect((await send("GET", m.feed_id, "/posts/ghost")).status).toBe(404);
  });
});

describe("R2 deletes that fail", () => {
  it("deleting a post still succeeds; the objects are queued and removed by the alarm", async () => {
    const m = await mintFeed(SELF);
    await send("PUT", m.feed_id, "/posts/p1/blobs/b1", "att");
    await putPost(m.feed_id, "p1");
    const restore = breakR2Delete();
    expect((await send("DELETE", m.feed_id, "/posts/p1")).status).toBe(204);
    // Gone for readers at once, even though the bytes are still in R2.
    expect((await send("GET", m.feed_id, "/posts/p1")).status).toBe(404);
    expect((await send("GET", m.feed_id, "/posts/p1/blobs/b1")).status).toBe(404);
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/posts/p1`)).not.toBeNull();
    expect(await tableCount(m.feed_id, "gc")).toBe(2);

    restore();
    expect(await runDurableObjectAlarm(feedStub(m.feed_id))).toBe(true);
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/posts/p1`)).toBeNull();
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/blobs/p1/b1`)).toBeNull();
    expect(await tableCount(m.feed_id, "gc")).toBe(0);
  });

  it("an edit still succeeds; the old revision is removed later", async () => {
    const m = await mintFeed(SELF);
    await putPost(m.feed_id, "p1", "one");
    const restore = breakR2Delete();
    expect((await send("PUT", m.feed_id, "/posts/p1/rev/2", "two")).status).toBe(204);
    expect((await send("GET", m.feed_id, "/posts/p1")).status).toBe(404);
    expect(await (await send("GET", m.feed_id, "/posts/p1/rev/2")).text()).toBe("two");
    restore();
    await runDurableObjectAlarm(feedStub(m.feed_id));
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/posts/p1`)).toBeNull();
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/posts/p1.r2`)).not.toBeNull();
  });

  it("deleting a feed is final even when R2 fails; the alarm finishes the job", async () => {
    const m = await mintFeed(SELF);
    await putPost(m.feed_id, "p1");
    const restore = breakR2Delete();
    expect((await send("DELETE", m.feed_id, "")).status).toBe(204);
    // The feed cannot come back with rows that point at deleted objects.
    await runInDurableObject(feedStub(m.feed_id), async (_i, state) => {
      state.abort("reload");
    }).catch(() => undefined);
    const stub = feedStub(m.feed_id);
    expect(await stub.authKey()).toBeNull();
    const recreate = await SELF.fetch(
      await signedHmacRequest("POST", "/feeds", {
        body: JSON.stringify({
          feed_id: m.feed_id,
          auth_key: m.auth_key,
          member_card: { member_id: m.member_id, identity_pubkey: randomBase64(32), name: "d" },
        }),
      }),
    );
    expect(recreate.status).toBe(503);
    expect(await errorOf(recreate)).toBe("feed-purging");

    restore();
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/posts/p1`)).toBeNull();
    await runInDurableObject(stub, async (_i, state) => {
      expect(state.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'feed'").toArray()).toEqual([]);
    });
  });
});

describe("the daily sweep", () => {
  it("removes objects no row accounts for once they are a day old, and nothing else", async () => {
    const m = await mintFeed(SELF);
    await putPost(m.feed_id, "kept");
    await send("PUT", m.feed_id, "/posts/kept/blobs/b1", "att");
    const stray = [`feeds/${m.feed_id}/posts/leaked`, `feeds/${m.feed_id}/posts/kept.r7`];
    for (const k of stray) await env.BUCKET.put(k, "x");
    const other = await mintFeed(SELF);
    await putPost(other.feed_id, "theirs");

    // Too young: an upload whose row may be about to land.
    await runInDurableObject(feedStub(m.feed_id), (instance) => instance.alarm());
    for (const k of stray) expect(await env.BUCKET.head(k)).not.toBeNull();

    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 25 * 3600 * 1000);
    await runInDurableObject(feedStub(m.feed_id), (instance) => instance.alarm());
    for (const k of stray) expect(await env.BUCKET.head(k)).toBeNull();
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/posts/kept`)).not.toBeNull();
    expect(await env.BUCKET.head(`feeds/${m.feed_id}/blobs/kept/b1`)).not.toBeNull();
    expect(await env.BUCKET.head(`feeds/${other.feed_id}/posts/theirs`)).not.toBeNull();
  });
});

describe("what a signature covers", () => {
  let n = 100;
  const ip = (): string => `198.51.100.${n++}`;

  it("the body: a JSON body that does not match its signed hash is refused", async () => {
    const m = await mintFeed(SELF);
    const mid = randomMemberId();
    const card = (name: string): string =>
      JSON.stringify({ member_id: mid, identity_pubkey: randomBase64(32), name });
    const good = await signedFeedRequest("PUT", `/feeds/${m.feed_id}/members/${mid}`, m.feed_id, {
      body: card("phone"),
    });
    // Same headers (signature and declared hash), different body.
    const swapped = new Request(good.url, { method: "PUT", headers: good.headers, body: card("evil") });
    const res = await SELF.fetch(swapped);
    expect(res.status).toBe(400);
    expect(await errorOf(res)).toBe("body-hash-mismatch");
  });

  it("the body: an upload that does not match its signed hash is refused and not stored", async () => {
    const m = await mintFeed(SELF);
    const good = await signedFeedRequest("PUT", `/feeds/${m.feed_id}/posts/p1`, m.feed_id, {
      body: "real!",
    });
    const res = await SELF.fetch(
      new Request(good.url, { method: "PUT", headers: good.headers, body: "fake!" }),
    );
    expect(res.status).toBe(400);
    expect(await errorOf(res)).toBe("body-hash-mismatch");
    expect((await send("GET", m.feed_id, "/posts/p1")).status).toBe(404);
    expect(await tableCount(m.feed_id, "posts")).toBe(0);
  });

  it("an upload must declare its hash", async () => {
    const m = await mintFeed(SELF);
    const req = await signedFeedRequest("PUT", `/feeds/${m.feed_id}/posts/p1`, m.feed_id, {
      body: "x",
      bodyHash: null,
    });
    // Without the header the signed hash is empty, so the MAC no longer matches.
    expect((await SELF.fetch(req)).status).toBe(401);
  });

  it("the query: changing a signed parameter invalidates the request", async () => {
    const m = await mintFeed(SELF);
    const good = await signedFeedRequest("GET", `/feeds/${m.feed_id}/posts?since=0`, m.feed_id, {
      ip: ip(),
    });
    const moved = new Request(good.url.replace("since=0", "since=5"), { headers: good.headers });
    expect((await SELF.fetch(moved)).status).toBe(401);
    expect((await SELF.fetch(good)).status).toBe(200);
  });

  it("the method and path: a signature for one route is useless on another", async () => {
    const m = await mintFeed(SELF);
    const good = await signedFeedRequest("GET", `/feeds/${m.feed_id}/meta`, m.feed_id, { ip: ip() });
    const res = await SELF.fetch(
      new Request(`${BASE}/feeds/${m.feed_id}`, { method: "DELETE", headers: good.headers }),
    );
    expect(res.status).toBe(401);
    expect((await SELF.fetch(good)).status).toBe(200);
  });

  it("auth in the query string is accepted only on /ws", async () => {
    const m = await mintFeed(SELF);
    const signedReq = await signedFeedRequest("GET", `/feeds/${m.feed_id}/meta`, m.feed_id);
    const token = signedReq.headers.get("Authorization")!.split(" ")[1];
    const res = await SELF.fetch(`${BASE}/feeds/${m.feed_id}/meta?auth=${token}`);
    expect(res.status).toBe(401);
    expect(await errorOf(res)).toBe("missing-feed-mac");
  });
});

describe("two writers at once", () => {
  it("concurrent edits of one post: one wins, the other is told to re-read", async () => {
    const m = await mintFeed(SELF);
    await putPost(m.feed_id, "p1", "one");
    const [a, b] = await Promise.all([
      send("PUT", m.feed_id, "/posts/p1/rev/2", "from-a"),
      send("PUT", m.feed_id, "/posts/p1/rev/2", "from-b"),
    ]);
    expect([a.status, b.status].sort()).toEqual([204, 409]);
    const body = await (await send("GET", m.feed_id, "/posts/p1/rev/2")).text();
    expect(body).toBe(a.status === 204 ? "from-a" : "from-b");
  });

  it("concurrent uploads cannot jointly exceed the quota", async () => {
    // vitest.config.mts gives every feed a 65536-byte quota.
    const m = await mintFeed(SELF);
    const big = "x".repeat(40_000);
    const [a, b] = await Promise.all([putPost(m.feed_id, "a", big), putPost(m.feed_id, "b", big)]);
    expect([a.status, b.status].sort()).toEqual([204, 507]);
  });

  it("an edit that would cross the quota is refused and the post is unchanged", async () => {
    const m = await mintFeed(SELF);
    await putPost(m.feed_id, "p1", "small");
    const res = await send("PUT", m.feed_id, "/posts/p1/rev/2", "x".repeat(70_000));
    expect(res.status).toBe(507);
    expect(await (await send("GET", m.feed_id, "/posts/p1")).text()).toBe("small");
  });
});

describe("request plumbing", () => {
  it("CORS: a listed origin is allowed, including the body-hash header; others get nothing", async () => {
    const allowed = await SELF.fetch(`${BASE}/feeds/${randomFeedId()}/meta`, {
      method: "OPTIONS",
      headers: { Origin: "https://nomnom.spencerjireh.com" },
    });
    expect(allowed.status).toBe(204);
    expect(allowed.headers.get("Access-Control-Allow-Origin")).toBe("https://nomnom.spencerjireh.com");
    expect(allowed.headers.get("Access-Control-Allow-Headers")).toContain("X-Nomnom-Sha256");

    const other = await SELF.fetch(`${BASE}/health`, { headers: { Origin: "https://evil.example" } });
    expect(other.headers.get("Access-Control-Allow-Origin")).toBeNull();
    const local = await SELF.fetch(`${BASE}/health`, { headers: { Origin: "http://localhost:5173" } });
    expect(local.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });

  it("errors carry CORS headers too, so a browser can read them", async () => {
    const res = await SELF.fetch(`${BASE}/feeds/${randomFeedId()}/meta`, {
      headers: { Origin: "https://nomnom.spencerjireh.com" },
    });
    expect(res.status).toBe(401);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe("https://nomnom.spencerjireh.com");
  });

  it("a JSON body over the cap is refused before it is read", async () => {
    const res = await SELF.fetch(
      await signedHmacRequest("POST", "/feeds", { body: JSON.stringify({ pad: "x".repeat(70_000) }) }),
    );
    expect(res.status).toBe(413);
  });

  it("a fault inside the feed object is a 502 the client can retry", async () => {
    const m = await mintFeed(SELF);
    await runInDurableObject(feedStub(m.feed_id), async (_i, state) => {
      state.storage.sql.exec("DROP TABLE posts");
    });
    const res = await send("GET", m.feed_id, "/posts?since=0");
    expect(res.status).toBe(502);
    expect(await errorOf(res)).toBe("feed-unavailable");
  });
});

describe("throttle coverage", () => {
  it("wrong relay secrets are throttled like wrong passwords", async () => {
    const ip = "198.51.100.200";
    let last = 0;
    for (let i = 0; i < 11; i++) {
      const res = await SELF.fetch(
        await signedHmacRequest("GET", "/auth", { secret: "wrong", ip }),
      );
      last = res.status;
    }
    expect(last).toBe(429);
    // Blocked means blocked: the right secret does not get through either.
    expect((await SELF.fetch(await signedHmacRequest("GET", "/auth", { ip }))).status).toBe(429);
  });

  it("asking to create a feed that exists counts as a guess", async () => {
    const m = await mintFeed(SELF);
    const ip = "198.51.100.201";
    const again = async (): Promise<Response> =>
      SELF.fetch(
        await signedHmacRequest("POST", "/feeds", {
          ip,
          body: JSON.stringify({
            feed_id: m.feed_id,
            auth_key: randomHex(32),
            member_card: { member_id: randomMemberId(), identity_pubkey: randomBase64(32), name: "d" },
          }),
        }),
      );
    for (let i = 0; i < 10; i++) expect((await again()).status).toBe(409);
    expect((await again()).status).toBe(429);
  });

  it("ipv6Prefix64 expands compressed addresses before cutting to /64", () => {
    expect(ipv6Prefix64("2001:db8:1:2:3:4:5:6")).toBe("2001:0db8:0001:0002");
    expect(ipv6Prefix64("2001:db8::1")).toBe("2001:0db8:0000:0000");
    expect(ipv6Prefix64("2001:db8:1::5:6")).toBe("2001:0db8:0001:0000");
    expect(ipv6Prefix64("::1")).toBe("0000:0000:0000:0000");
    expect(ipv6Prefix64("::ffff:192.0.2.1")).toBe("0000:0000:0000:0000");
    expect(ipv6Prefix64("not-an-address")).toBeNull();
    expect(ipv6Prefix64("1::2::3")).toBeNull();
  });
});
