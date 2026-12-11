// The /feeds/:id/* routes. The Worker has authenticated the request by the
// time one of these runs; each validates its ids and body and hands the work
// to the feed's Durable Object (src/feed.ts).
//
// Downloads are the exception: once the object confirms a live row, the
// Worker streams the ciphertext straight from R2, so it never crosses the
// object.

import { forgetFeed } from "./authn";
import { declaredBodyHash } from "./crypto-util";
import type { Env } from "./env";
import type { Feed } from "./feed";
import {
  LIST_LIMIT_DEFAULT,
  MAX_MEMBER_CARD_BYTES,
  blobKey,
  postKey,
  type DoResult,
  type MemberCard,
} from "./feed-types";
import {
  MAX_BODY_BYTES,
  errorResponse,
  feedTag,
  jsonResponse,
  log,
  parseCount,
  readSignedJson,
  rejectBody,
} from "./http";
import {
  byteLength,
  isValidCard,
  validateBlobId,
  validateMemberId,
  validatePostId,
} from "./validate";

interface Call {
  env: Env;
  req: Request;
  url: URL;
  feedId: string;
  stub: DurableObjectStub<Feed>;
  // Path captures of the matched route.
  m: RegExpMatchArray;
}

type Handler = (c: Call) => Promise<Response> | Response;

interface Route {
  re: RegExp;
  // Validates the path captures; an error here wins over any method handler.
  guard?: (m: RegExpMatchArray) => Response | null;
  methods: Record<string, Handler>;
}

// Fold a Durable Object result into a Response: the value as JSON, or an
// empty body for 204.
export function fromResult<T>(r: DoResult<T>, okStatus: number): Response {
  if (!r.ok) return errorResponse(r.error, r.status);
  if (okStatus === 204) return new Response(null, { status: 204 });
  return jsonResponse(r.value, okStatus);
}

export function methodNotAllowed(allow: string): Response {
  const res = errorResponse("method-not-allowed", 405);
  res.headers.set("Allow", allow);
  return res;
}

// Validate a member card and produce the JSON the object stores verbatim.
export function checkCard(
  card: unknown,
  expectMemberId?: string,
): { card: MemberCard; json: string } | Response {
  if (!isValidCard(card, expectMemberId)) return errorResponse("bad-member-card", 400);
  const json = JSON.stringify(card);
  if (byteLength(json) > MAX_MEMBER_CARD_BYTES) return errorResponse("member-card-too-large", 413);
  return { card, json };
}

const badPost = (m: RegExpMatchArray): Response | null =>
  validatePostId(m[1]) ? null : errorResponse("bad-post-id", 400);

const badBlob = (m: RegExpMatchArray): Response | null =>
  badPost(m) ?? (validateBlobId(m[2]) ? null : errorResponse("bad-blob-id", 400));

const since = (c: Call): number => parseCount(c.url.searchParams.get("since"));
const wait = (c: Call): number => parseCount(c.url.searchParams.get("wait"));

// Forward an upload to the object. The ORIGINAL request goes with only the
// URL rewritten: its body carries the client's known Content-Length, which R2
// needs. A Request built from a bare ReadableStream would go out chunked.
function upload(c: Call, path: string): Promise<Response> | Response {
  const refused = rejectBody(c.req, MAX_BODY_BYTES);
  if (refused !== null) return refused;
  const hash = declaredBodyHash(c.req);
  if (hash === null || hash === "") return errorResponse("missing-body-hash", 400);
  return c.stub.fetch(new Request(`https://feed${path}`, c.req));
}

async function download(c: Call, postId: string, rev: number, blobId: string | null): Promise<Response> {
  if (!(await c.stub.readable(postId, rev, blobId))) return errorResponse("not-found", 404);
  const key = blobId === null ? postKey(c.feedId, postId, rev) : blobKey(c.feedId, postId, blobId);
  const obj = await c.env.BUCKET.get(key);
  if (obj === null) return errorResponse("not-found", 404);
  return new Response(obj.body, {
    status: 200,
    headers: { "Content-Type": "application/octet-stream" },
  });
}

const ROUTES: Route[] = [
  {
    re: /^\/?$/,
    methods: {
      DELETE: async (c) => {
        const r = await c.stub.purge();
        forgetFeed(c.feedId);
        if (r.ok) log("feed-deleted", { feed: feedTag(c.feedId) });
        return fromResult(r, 204);
      },
    },
  },
  {
    re: /^\/meta$/,
    methods: { GET: async (c) => fromResult(await c.stub.meta(), 200) },
  },
  {
    re: /^\/members$/,
    methods: {
      GET: async (c) => fromResult(await c.stub.listMembers(since(c), wait(c)), 200),
    },
  },
  {
    re: /^\/members\/([^/]+)$/,
    guard: (m) => (validateMemberId(m[1]) ? null : errorResponse("bad-member-id", 400)),
    methods: {
      PUT: async (c) => {
        const body = await readSignedJson(c.req);
        if (body instanceof Response) return body;
        const parsed = checkCard(body.value, c.m[1]);
        if (parsed instanceof Response) return parsed;
        return fromResult(await c.stub.putMember(parsed.card, parsed.json), 204);
      },
      DELETE: async (c) => fromResult(await c.stub.deleteMember(c.m[1]), 204),
    },
  },
  {
    re: /^\/posts$/,
    methods: {
      GET: async (c) => {
        const limit = parseCount(c.url.searchParams.get("limit"), LIST_LIMIT_DEFAULT);
        return fromResult(await c.stub.listPosts(since(c), wait(c), limit), 200);
      },
    },
  },
  {
    re: /^\/posts\/([^/]+)$/,
    guard: badPost,
    methods: {
      PUT: (c) => upload(c, `/posts/${c.m[1]}`),
      GET: (c) => download(c, c.m[1], 1, null),
      DELETE: async (c) => fromResult(await c.stub.deletePost(c.m[1]), 204),
    },
  },
  {
    re: /^\/posts\/([^/]+)\/rev\/([1-9][0-9]{0,8})$/,
    guard: badPost,
    methods: {
      PUT: (c) => upload(c, `/posts/${c.m[1]}/rev/${c.m[2]}`),
      GET: (c) => download(c, c.m[1], Number(c.m[2]), null),
    },
  },
  {
    re: /^\/posts\/([^/]+)\/pin$/,
    guard: badPost,
    methods: {
      PUT: async (c) => fromResult(await c.stub.setPinned(c.m[1], true), 204),
      DELETE: async (c) => fromResult(await c.stub.setPinned(c.m[1], false), 204),
    },
  },
  {
    re: /^\/posts\/([^/]+)\/blobs\/([^/]+)$/,
    guard: badBlob,
    methods: {
      PUT: (c) => upload(c, `/posts/${c.m[1]}/blobs/${c.m[2]}`),
      GET: (c) => download(c, c.m[1], 1, c.m[2]),
    },
  },
  {
    re: /^\/ws$/,
    methods: {
      GET: (c) => {
        if (c.req.headers.get("Upgrade") !== "websocket") {
          return errorResponse("expected-websocket", 426);
        }
        const target = new URL("https://feed/ws");
        target.searchParams.set("since", String(since(c)));
        return c.stub.fetch(new Request(target, c.req));
      },
    },
  },
];

export async function routeFeed(
  env: Env,
  feedId: string,
  subpath: string,
  req: Request,
  url: URL,
): Promise<Response> {
  for (const route of ROUTES) {
    const m = subpath.match(route.re);
    if (m === null) continue;
    const handler = route.methods[req.method];
    if (handler === undefined) {
      return methodNotAllowed([...Object.keys(route.methods), "OPTIONS"].join(", "));
    }
    const refused = route.guard?.(m);
    if (refused) return refused;
    const stub = env.FEED.get(env.FEED.idFromName(feedId));
    return await handler({ env, req, url, feedId, stub, m });
  }
  return errorResponse("not-found", 404);
}
