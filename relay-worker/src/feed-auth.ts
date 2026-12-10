// Per-feed request authentication for /feeds/:id/* endpoints.
//
// Authorization: NMNM-FEEDKEY-SHA256 <unix_ts>:<hex_mac>
//   mac = HMAC-SHA256(auth_key, method + "\n" + path + "\n" + unix_ts)
//
// `auth_key` is 32 bytes the client derives from the channel password
// (scrypt, then HKDF with its own info string) and registers at mint. The
// relay stores it and nothing else: the encryption key is a sibling HKDF
// output the relay never sees, so holding `auth_key` lets the relay check who
// may talk to a feed without being able to read it.
//
// An unknown feed and a wrong MAC are deliberately indistinguishable (same
// status, same body, same work), because the feed id is itself derived from
// the password: telling them apart would turn the relay into a password
// oracle. Envelope problems (missing header, malformed, clock skew) are
// decided before any key is looked up and reveal nothing, so they keep their
// own reasons.

import {
  constantTimeEqualHex,
  hexToBytes,
  hmacSha256Hex,
  parseSignedAuth,
  type AuthResult,
} from "./crypto-util";

export type { AuthResult } from "./crypto-util";

const AUTH_PREFIX = "NMNM-FEEDKEY-SHA256 ";
// Stand-in key for unknown feeds, so the miss path does the same HMAC work.
const DUMMY_KEY = new Uint8Array(32);

export type FeedAuthEnvelope =
  | { ok: true; tsStr: string; macHex: string }
  | Extract<AuthResult, { ok: false }>;

// Parse the `<ts>:<mac>` envelope from the Authorization header, or from the
// `?auth=` query param (a browser WebSocket cannot set headers). The MAC signs
// the bare pathname, so carrying it in the query does not change what is
// signed.
export function parseFeedAuth(req: Request, url: URL): FeedAuthEnvelope {
  let header = req.headers.get("Authorization") ?? "";
  if (!header.startsWith(AUTH_PREFIX)) {
    const q = url.searchParams.get("auth");
    if (q) header = AUTH_PREFIX + q;
  }
  return parseSignedAuth(header, AUTH_PREFIX, {
    missing: "missing-feed-mac",
    bad: "bad-feed-mac",
  });
}

// True iff the envelope's MAC verifies under the feed's stored auth key.
// `authKeyHex` is null for a feed that does not exist; the answer is then
// always false, after the same amount of work.
export async function verifyFeedMac(
  req: Request,
  url: URL,
  env: { tsStr: string; macHex: string },
  authKeyHex: string | null,
): Promise<boolean> {
  const key = authKeyHex === null ? DUMMY_KEY : hexToBytes(authKeyHex);
  const msg = `${req.method}\n${url.pathname}\n${env.tsStr}`;
  const expected = await hmacSha256Hex(key, msg);
  const match = constantTimeEqualHex(expected, env.macHex);
  return authKeyHex !== null && match;
}
