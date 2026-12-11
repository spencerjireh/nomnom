// Auth for /feeds/:id/* requests: signed with the channel's auth key, which
// the relay stored when the channel was created. See request-auth.ts for what
// the signature covers.

import { FEED_AUTH_PREFIX } from "./constants";
import { authEnvelope, signedHeaders } from "./request-auth";

export function feedHeaders(
  authKey: Uint8Array,
  method: string,
  path: string,
  body?: Uint8Array | string,
): Promise<Record<string, string>> {
  return signedHeaders(FEED_AUTH_PREFIX, authKey, method, path, body);
}

/** The `?auth=` value for the WebSocket, where a browser cannot set headers.
 * `path` must include the socket's own query (`?since=`), which is signed. */
export function feedAuthEnvelope(authKey: Uint8Array, path: string, nowSeconds?: number): string {
  return authEnvelope(authKey, "GET", path, "", nowSeconds);
}
