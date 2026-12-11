// Feed auth: `Authorization: NMNM-FEEDKEY-SHA256 <ts>:<mac>`, signed with the
// feed's auth key.
//
// The auth key is derived on the client from the channel password (scrypt,
// then HKDF) and registered with the relay when the feed is created. It lets
// the relay tell members from strangers; it cannot decrypt anything, because
// the encryption key is a separate HKDF output the relay never sees.
//
// A browser cannot set headers on a WebSocket, so the `/ws` route alone also
// accepts the same `<ts>:<mac>` as an `auth` query parameter (which is left
// out of the signed query, see `canonicalQuery`).

import {
  declaredBodyHash,
  hexToBytes,
  parseSignedAuth,
  verifySigned,
  type Envelope,
} from "./crypto-util";

const AUTH_PREFIX = "NMNM-FEEDKEY-SHA256 ";
// Stand-in key for unknown feeds, so the miss path does the same HMAC work.
const DUMMY_KEY = new Uint8Array(32);

export function parseFeedAuth(req: Request, url: URL, allowQuery: boolean): Envelope {
  let header = req.headers.get("Authorization") ?? "";
  if (!header.startsWith(AUTH_PREFIX) && allowQuery) {
    const q = url.searchParams.get("auth");
    if (q) header = AUTH_PREFIX + q;
  }
  return parseSignedAuth(header, AUTH_PREFIX, {
    missing: "missing-feed-mac",
    bad: "bad-feed-mac",
  });
}

// True iff the request is signed with the feed's auth key. `authKeyHex` is
// null for a feed that does not exist; the answer is then always false, after
// the same amount of work. A malformed body-hash header also verifies false.
export async function verifyFeedMac(
  req: Request,
  url: URL,
  envelope: { tsStr: string; macHex: string },
  authKeyHex: string | null,
): Promise<boolean> {
  const key = authKeyHex === null ? DUMMY_KEY : hexToBytes(authKeyHex);
  const match = await verifySigned(req, url, envelope, key, declaredBodyHash(req) ?? "");
  return authKeyHex !== null && match && declaredBodyHash(req) !== null;
}
