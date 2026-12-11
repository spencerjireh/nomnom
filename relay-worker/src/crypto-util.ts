// Request signing shared by both auth schemes (src/auth.ts, src/feed-auth.ts).
//
// A signed request carries `Authorization: <scheme> <ts>:<mac>` where
//
//   mac = HMAC-SHA256(key, method \n path \n query \n ts \n body-sha256)
//
// - `path` is the URL pathname.
// - `query` is every query parameter except `auth`, as `k=v` pairs sorted by
//   key then value and joined with `&` (empty when there are none).
// - `ts` is unix seconds; the relay accepts +/- TIMESTAMP_WINDOW_SEC.
// - `body-sha256` is the lowercase hex SHA-256 of the request body, which the
//   client also sends as `X-Nomnom-Sha256`; empty for a request with no body.
//
// So a signature is good for exactly one method, path, query and body, for
// five minutes. The relay checks the body against the declared hash before it
// acts on it (JSON bodies here, uploads by R2's own checksum on write).

export const TIMESTAMP_WINDOW_SEC = 300;
export const BODY_HASH_HEADER = "X-Nomnom-Sha256";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export type AuthResult =
  | { ok: true }
  | { ok: false; status: number; reason: string };

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length >> 1);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function constantTimeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

// HMAC-SHA256 over `msg`, as hex. `key` is bytes for a feed's auth key and a
// string (UTF-8) for the relay's deployment secret.
export async function hmacSha256Hex(key: Uint8Array | string, msg: string): Promise<string> {
  const enc = new TextEncoder();
  const keyBytes = typeof key === "string" ? enc.encode(key) : key;
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, enc.encode(msg));
  return bytesToHex(new Uint8Array(sig));
}

export function canonicalQuery(params: URLSearchParams): string {
  const pairs: [string, string][] = [];
  for (const [k, v] of params) {
    if (k !== "auth") pairs.push([k, v]);
  }
  pairs.sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

export function signedMessage(
  method: string,
  url: URL,
  tsStr: string,
  bodyHashHex: string,
): string {
  return `${method}\n${url.pathname}\n${canonicalQuery(url.searchParams)}\n${tsStr}\n${bodyHashHex}`;
}

// The body hash a request declares: "" when the header is absent, null when
// it is present but not 64 lowercase hex characters.
export function declaredBodyHash(req: Request): string | null {
  const raw = req.headers.get(BODY_HASH_HEADER);
  if (raw === null) return "";
  return SHA256_HEX_RE.test(raw) ? raw : null;
}

export type Envelope = { ok: true; tsStr: string; macHex: string } | Extract<AuthResult, { ok: false }>;

// Parse `<scheme> <ts>:<mac>` and check the timestamp window.
//   header missing or wrong scheme      -> 401 `missing-<...>`
//   malformed `<ts>:<mac>`              -> 401 `bad-<...>`
//   timestamp outside the window        -> 401 `clock-skew`
export function parseSignedAuth(
  header: string,
  prefix: string,
  reasons: { missing: string; bad: string },
): Envelope {
  if (!header.startsWith(prefix)) {
    return { ok: false, status: 401, reason: reasons.missing };
  }
  const rest = header.slice(prefix.length);
  const colon = rest.indexOf(":");
  if (colon < 0) return { ok: false, status: 401, reason: reasons.bad };
  const tsStr = rest.slice(0, colon);
  const macHex = rest.slice(colon + 1).toLowerCase();
  const ts = Number.parseInt(tsStr, 10);
  if (!Number.isFinite(ts) || tsStr !== String(ts)) {
    return { ok: false, status: 401, reason: reasons.bad };
  }
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - ts) > TIMESTAMP_WINDOW_SEC) {
    return { ok: false, status: 401, reason: "clock-skew" };
  }
  return { ok: true, tsStr, macHex };
}

// True iff `envelope` is a valid signature of this request under `key`.
export async function verifySigned(
  req: Request,
  url: URL,
  envelope: { tsStr: string; macHex: string },
  key: Uint8Array | string,
  bodyHashHex: string,
): Promise<boolean> {
  const expected = await hmacSha256Hex(key, signedMessage(req.method, url, envelope.tsStr, bodyHashHex));
  return constantTimeEqualHex(expected, envelope.macHex);
}
