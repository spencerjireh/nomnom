// nomnom relay: entry point and top-level routing.
//
// The relay stores ciphertext and an index of it. It never sees a password, a
// decryption key or plaintext; clients encrypt and sign before upload.
//
//   GET    /health                                public: {ok, version, schema}
//   GET    /auth                                  relay secret: check a pasted secret (204)
//   POST   /feeds                                 relay secret: create a feed
//   DELETE /feeds/:id                             delete the feed and everything in it
//   GET    /feeds/:id/meta                        created_at, last_used_at, used, quota
//   GET    /feeds/:id/members?since=&wait=        the roster and its cursor (long-poll)
//   PUT    /feeds/:id/members/:mid                join, or rename
//   DELETE /feeds/:id/members/:mid                leave, or remove a device
//   GET    /feeds/:id/posts?since=&wait=&limit=   rows changed since a cursor (long-poll, paged)
//   PUT    /feeds/:id/posts/:pid                  new post
//   GET    /feeds/:id/posts/:pid[/rev/:n]         a post body (the bare path is revision 1)
//   PUT    /feeds/:id/posts/:pid/rev/:n           edit: n must be the current revision + 1
//   DELETE /feeds/:id/posts/:pid                  delete (leaves a tombstone row)
//   PUT    /feeds/:id/posts/:pid/pin              pin
//   DELETE /feeds/:id/posts/:pid/pin              unpin
//   PUT    /feeds/:id/posts/:pid/blobs/:bid       attachment (upload before the post)
//   GET    /feeds/:id/posts/:pid/blobs/:bid       an attachment
//   GET    /feeds/:id/ws?since=&auth=             WebSocket: replay from a cursor, then live
//
// Everything under /feeds/:id is signed with the feed's auth key
// (src/feed-auth.ts); src/crypto-util.ts says what a signature covers.
// Errors are always `{"error": "<reason>"}`. 502 means "try again"; any other
// 4xx/5xx means the request itself will not succeed as sent.
//
// CORS: the browser client sends an Authorization header, which is not
// CORS-safelisted, so every cross-origin request is preflighted.

import { authFeed, authRelay, countFailure } from "./authn";
import { BODY_HASH_HEADER } from "./crypto-util";
import { corsOrigins, type Env } from "./env";
import { Feed } from "./feed";
import { SCHEMA } from "./feed-schema";
import { errorResponse, errorText, feedTag, jsonResponse, log, readSignedJson } from "./http";
import { AuthLimiter } from "./limiter";
import { checkCard, methodNotAllowed, routeFeed } from "./routes";
import { validateAuthKey, validateFeedId } from "./validate";

export { Feed, AuthLimiter };

function corsHeaders(req: Request, env: Env): Record<string, string> {
  const origin = req.headers.get("Origin") ?? "";
  if (!corsOrigins(env).has(origin)) return {};
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": `Authorization, Content-Type, ${BODY_HASH_HEADER}`,
    "Access-Control-Expose-Headers": "Retry-After",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

function withCors(res: Response, req: Request, env: Env): Response {
  // A 101 carries the WebSocket on the Response object itself; rebuilding it
  // would drop the socket. Browsers do not apply CORS to upgrades anyway.
  if (res.status === 101) return res;
  const cors = corsHeaders(req, env);
  if (Object.keys(cors).length === 0) return res;
  // Build a fresh Response rather than mutating res.headers, which throws
  // when the response's headers are immutable.
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(cors)) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

// POST /feeds. The client names the feed: the id and the auth key are both
// derived from the channel password, so every device that knows the password
// computes the same pair. A taken id means the channel already exists.
async function createFeed(env: Env, req: Request): Promise<Response> {
  const read = await readSignedJson(req);
  if (read instanceof Response) return read;
  const body = read.value as {
    feed_id?: unknown;
    auth_key?: unknown;
    member_card?: unknown;
  } | null;
  if (typeof body !== "object" || body === null) return errorResponse("bad-json", 400);
  if (!validateFeedId(body.feed_id)) return errorResponse("bad-feed-id", 400);
  if (!validateAuthKey(body.auth_key)) return errorResponse("bad-auth-key", 400);
  const parsed = checkCard(body.member_card);
  if (parsed instanceof Response) return parsed;
  const feedId = body.feed_id;
  const stub = env.FEED.get(env.FEED.idFromName(feedId));
  const r = await stub.create(feedId, body.auth_key, parsed.card, parsed.json);
  if (r.ok) {
    log("feed-created", { feed: feedTag(feedId) });
    return jsonResponse({ feed_id: feedId, created_at: r.value.created_at }, 201);
  }
  // "Already exists" tells the caller that a password is in use, so it is
  // throttled like any other guess.
  if (r.error === "feed-exists") {
    const blocked = await countFailure(env, req, "create existing feed");
    if (blocked !== null) return blocked;
  }
  return errorResponse(r.error, r.status);
}

async function route(req: Request, env: Env, url: URL): Promise<Response> {
  const path = url.pathname;
  if (path === "/health") {
    if (req.method !== "GET") return methodNotAllowed("GET, OPTIONS");
    return jsonResponse({ ok: true, version: env.VERSION ?? "dev", schema: SCHEMA }, 200);
  }

  if (!env.NOMNOM_HMAC_SECRET) {
    log("misconfigured", { missing: "NOMNOM_HMAC_SECRET" });
    return errorResponse("relay-misconfigured", 500);
  }

  if (path === "/auth") {
    if (req.method !== "GET") return methodNotAllowed("GET, OPTIONS");
    return (await authRelay(req, env, url)) ?? new Response(null, { status: 204 });
  }

  if (path === "/feeds") {
    if (req.method !== "POST") return methodNotAllowed("POST, OPTIONS");
    return (await authRelay(req, env, url)) ?? (await createFeed(env, req));
  }

  const feedMatch = path.match(/^\/feeds\/([^/]+)(\/.*)?$/);
  if (feedMatch !== null) {
    const feedId = feedMatch[1];
    const subpath = feedMatch[2] ?? "";
    if (!validateFeedId(feedId)) return errorResponse("bad-feed-id", 400);
    // A rejected call into a Durable Object (evicted mid-call, runtime fault)
    // is 502, so clients can tell "retry" from "your request is wrong".
    try {
      const denied = await authFeed(req, env, url, feedId, subpath === "/ws");
      if (denied !== null) return denied;
      return await routeFeed(env, feedId, subpath, req, url);
    } catch (e) {
      log("feed-unavailable", {
        feed: feedTag(feedId),
        method: req.method,
        route: subpath.replace(/\/[A-Za-z0-9_-]{9,}/g, "/:id"),
        error: errorText(e),
      });
      return errorResponse("feed-unavailable", 502);
    }
  }

  return errorResponse("not-found", 404);
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(req, env) });
    }
    const url = new URL(req.url);
    let res: Response;
    try {
      res = await route(req, env, url);
    } catch (e) {
      log("unhandled", { method: req.method, error: errorText(e) });
      res = errorResponse("internal-error", 500);
    }
    return withCors(res, req, env);
  },
};
