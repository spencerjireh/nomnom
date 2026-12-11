// Request signing, shared by both auth schemes. Mirrors nomnom's
// `_request_mac` and is verified by relay-worker/src/crypto-util.ts.
//
//   Authorization: <scheme> <unix_ts>:<hex_mac>
//   X-Nomnom-Sha256: <hex sha256 of the body>        (only with a body)
//   mac = HMAC-SHA256(key, method \n path \n query \n unix_ts \n body_hash)
//
// `query` is every parameter except `auth`, sorted, as `k=v` joined by `&`.
// `body_hash` is empty for a request without a body. Covering the query and
// the body means a captured signature cannot be replayed against another
// route or with different content. The relay allows +/-300s of clock skew.

import { bytesToHexDigest } from "./hex";
import { hmacSha256 } from "./primitives";

const enc = new TextEncoder();

export const BODY_HASH_HEADER = "X-Nomnom-Sha256";

export function canonicalQuery(query: string): string {
  const pairs: [string, string][] = [];
  for (const [k, v] of new URLSearchParams(query)) {
    if (k !== "auth") pairs.push([k, v]);
  }
  pairs.sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

/** Sign one request. `path` may carry a query string. */
export function requestMac(
  key: Uint8Array,
  method: string,
  path: string,
  ts: number,
  bodyHashHex = "",
): string {
  const q = path.indexOf("?");
  const bare = q < 0 ? path : path.slice(0, q);
  const query = q < 0 ? "" : path.slice(q + 1);
  const msg = `${method}\n${bare}\n${canonicalQuery(query)}\n${ts}\n${bodyHashHex}`;
  return bytesToHexDigest(hmacSha256(key, enc.encode(msg)));
}

/** `<ts>:<mac>`: the value after the scheme, and the `?auth=` value on /ws. */
export function authEnvelope(
  key: Uint8Array,
  method: string,
  path: string,
  bodyHashHex = "",
  nowSeconds?: number,
): string {
  const ts = nowSeconds ?? Math.floor(Date.now() / 1000);
  return `${ts}:${requestMac(key, method, path, ts, bodyHashHex)}`;
}

/** SHA-256 of a request body as lowercase hex, off the main thread's hot path
 * (WebCrypto hashes natively, which matters for a 100 MB attachment). */
export async function bodyHashHex(body: Uint8Array | string): Promise<string> {
  const bytes = typeof body === "string" ? enc.encode(body) : body;
  return bytesToHexDigest(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource)));
}

/** The headers that authenticate one request. */
export async function signedHeaders(
  scheme: string,
  key: Uint8Array,
  method: string,
  path: string,
  body?: Uint8Array | string,
): Promise<Record<string, string>> {
  if (body === undefined) return { Authorization: scheme + authEnvelope(key, method, path) };
  const hash = await bodyHashHex(body);
  return { Authorization: scheme + authEnvelope(key, method, path, hash), [BODY_HASH_HEADER]: hash };
}
