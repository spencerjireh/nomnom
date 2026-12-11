// Relay-secret auth: `Authorization: NMNM-HMAC-SHA256 <ts>:<mac>`, signed with
// the deployment secret (NOMNOM_HMAC_SECRET). Only two routes use it: the
// `/auth` probe and `POST /feeds`, which is how creating a channel is limited
// to whoever runs the relay. See src/crypto-util.ts for what the MAC covers.

import { declaredBodyHash, parseSignedAuth, verifySigned, type AuthResult } from "./crypto-util";

const AUTH_PREFIX = "NMNM-HMAC-SHA256 ";

export async function verifyHmac(req: Request, url: URL, secret: string): Promise<AuthResult> {
  const parsed = parseSignedAuth(req.headers.get("Authorization") ?? "", AUTH_PREFIX, {
    missing: "missing-mac",
    bad: "bad-mac",
  });
  if (!parsed.ok) return parsed;
  const bodyHash = declaredBodyHash(req);
  if (bodyHash === null) return { ok: false, status: 400, reason: "bad-body-hash" };
  if (!(await verifySigned(req, url, parsed, secret, bodyHash))) {
    return { ok: false, status: 401, reason: "bad-mac" };
  }
  return { ok: true };
}
