// Auth with the relay secret: only `GET /auth` and creating a channel need
// it. See request-auth.ts for what the signature covers.

import { RELAY_AUTH_PREFIX } from "./constants";
import { signedHeaders } from "./request-auth";

const enc = new TextEncoder();

export function relayHeaders(
  secret: string,
  method: string,
  path: string,
  body?: Uint8Array | string,
): Promise<Record<string, string>> {
  return signedHeaders(RELAY_AUTH_PREFIX, enc.encode(secret), method, path, body);
}
