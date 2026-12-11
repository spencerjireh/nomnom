import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  BASE,
  mintFeed,
  randomFeedId,
  signedFeedRequest,
} from "./helpers";

// Each test uses its own client address so counts never leak between tests.
let nextIp = 1;
function freshIp(): string {
  return `203.0.113.${nextIp++}`;
}

async function guess(ip: string, feedId = randomFeedId()): Promise<Response> {
  return SELF.fetch(
    await signedFeedRequest("GET", `/feeds/${feedId}/meta`, feedId, { ip }),
  );
}

async function meta(ip: string, feedId: string): Promise<Response> {
  return SELF.fetch(
    await signedFeedRequest("GET", `/feeds/${feedId}/meta`, feedId, { ip }),
  );
}

// wrangler.toml: AUTH_FAIL_LIMIT = 10.
const LIMIT = 10;

describe("failed-auth throttle", () => {
  it("allows LIMIT failures, then answers 429 with Retry-After", async () => {
    const ip = freshIp();
    for (let i = 0; i < LIMIT; i++) {
      expect((await guess(ip)).status).toBe(401);
    }
    const blocked = await guess(ip);
    expect(blocked.status).toBe(429);
    const body = (await blocked.json()) as { error: string; retry_after: number };
    expect(body.error).toBe("rate-limited");
    expect(String(body.retry_after)).toBe(blocked.headers.get("Retry-After"));
    const retry = Number(blocked.headers.get("Retry-After"));
    expect(retry).toBeGreaterThan(0);
    expect(retry).toBeLessThanOrEqual(900);
  });

  it("a correct guess while blocked still gets 429", async () => {
    const ip = freshIp();
    const m = await mintFeed(SELF);
    for (let i = 0; i <= LIMIT; i++) await guess(ip);
    // Right feed, right key, but this address has never proven it and is
    // blocked: it must not learn the guess was good.
    expect((await meta(ip, m.feed_id)).status).toBe(429);
  });

  it("a feed the client already proved keeps working while blocked", async () => {
    const ip = freshIp();
    const m = await mintFeed(SELF);
    expect((await meta(ip, m.feed_id)).status).toBe(200);
    for (let i = 0; i <= LIMIT; i++) await guess(ip);
    expect((await guess(ip)).status).toBe(429);
    expect((await meta(ip, m.feed_id)).status).toBe(200);
  });

  it("one address being blocked does not affect another", async () => {
    const noisy = freshIp();
    const quiet = freshIp();
    const m = await mintFeed(SELF);
    for (let i = 0; i <= LIMIT; i++) await guess(noisy);
    expect((await guess(noisy)).status).toBe(429);
    expect((await meta(quiet, m.feed_id)).status).toBe(200);
    expect((await guess(quiet)).status).toBe(401);
  });

  it("counts IPv6 clients by /64", async () => {
    const a = "2001:db8:1:2:aaaa::1";
    const b = "2001:db8:1:2:bbbb::2";
    for (let i = 0; i <= LIMIT; i++) await guess(a);
    expect((await guess(b)).status).toBe(429);
  });

  it("envelope errors are not counted", async () => {
    const ip = freshIp();
    const feedId = randomFeedId();
    for (let i = 0; i < LIMIT + 5; i++) {
      // No Authorization header at all.
      const res = await SELF.fetch(`${BASE}/feeds/${feedId}/meta`, {
        headers: { "CF-Connecting-IP": ip },
      });
      expect(res.status).toBe(401);
      expect(((await res.json()) as { error: string }).error).toBe("missing-feed-mac");
    }
    // Still has its full budget of real guesses.
    expect((await guess(ip)).status).toBe(401);
  });

  it("successes do not consume the budget", async () => {
    const ip = freshIp();
    const m = await mintFeed(SELF);
    for (let i = 0; i < LIMIT * 3; i++) {
      expect((await meta(ip, m.feed_id)).status).toBe(200);
    }
    expect((await guess(ip)).status).toBe(401);
  });
});
