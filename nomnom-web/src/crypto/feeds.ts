// Feed post crypto: a byte-exact port of nomnom.py's feed_seal / feed_open /
// blob_seal / blob_open and their helpers. A post sealed in the browser must
// open on a CLI Mac and vice-versa, so every byte here is fixed by the CLI.
//
// Every device derives the same symmetric feed key from the channel password
// (channel.ts). The relay never sees it: requests are authenticated with a
// separate auth key. Sender authenticity is separate again: each post carries
// an Ed25519 signature over a transcript that binds the feed, the slot, the
// revision, the sender, the text, every attachment's name/size/hash, and the
// AEAD nonce (so a signature can't be replayed against different ciphertext).
//
// A post's body is its markdown text. Each attachment is uploaded as its own
// sealed blob; the blob is not signed by itself, the post that names it
// carries its SHA-256 under the sender's signature.

import {
  BLOB_MAGIC,
  FEED_MAGIC,
  FEED_NONCE_LEN,
  FEED_MAC_LEN,
  FEED_HEADER_LEN,
  FEED_ENC_INFO,
  FEED_MAC_INFO,
  FEED_SIG_DOMAIN,
  POST_ID_RE,
  POST_MAX_ATTACHMENTS,
  POST_MAX_MIME_BYTES,
  POST_MAX_NAME_BYTES,
  POST_TAG_RE,
  POST_VERSION,
} from "./constants";
import { hkdf } from "./hkdf";
import { hmacSha256, sha256, timingSafeEqual } from "./primitives";
import { ed25519PubFromSeed, ed25519Sign, ed25519Verify } from "./ed25519";
import { bytesToHexDigest, hexToBytes } from "./hex";
import { streamXorInPlace } from "./stream";

const enc = new TextEncoder();
const EMPTY = new Uint8Array(0);
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX_RE = /^([0-9a-fA-F]{2})*$/;

/** One file attached to a post: the id of its sealed blob on the relay, and
 * what the sender signed about it. */
export interface Attachment {
  bid: string; // blob id
  fn: string; // filename
  fs: number; // size in bytes
  ch: string; // sha256(file), hex
  mime: string; // media type ("" if unknown)
}

/** A verified, decrypted post. */
export interface Post {
  sid: string; // slot id
  rev: number; // revision, 1 = as first posted
  smid: string; // sender member id
  sik: string; // sender Ed25519 pubkey, hex
  pa: number; // posted-at unix seconds
  ea: number; // edited-at unix seconds, 0 = never edited
  text: string; // markdown, possibly empty
  att: Attachment[];
}

/** Derive (encKey, macKey) from the feed key via HKDF-Expand. */
export function feedSubkeys(feedKey: Uint8Array): { encKey: Uint8Array; macKey: Uint8Array } {
  return {
    encKey: hkdf(EMPTY, feedKey, FEED_ENC_INFO, 32),
    macKey: hkdf(EMPTY, feedKey, FEED_MAC_INFO, 32),
  };
}

/** Per-request signature for /feeds/:id/* endpoints (keyed by the auth key). */
export function feedRequestMac(
  authKey: Uint8Array,
  method: string,
  path: string,
  ts: number,
): string {
  return bytesToHexDigest(hmacSha256(authKey, enc.encode(`${method}\n${path}\n${ts}`)));
}

function u64be(n: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
}

function isUint(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0 && v < 2 ** 53;
}

function isAscii(s: string): boolean {
  return /^[\x00-\x7f]*$/.test(s);
}

/** Validate one attachment entry of a post header; return a clean copy. Every
 * field is checked because the list is attacker-shaped input once a password
 * leaks: the filename names a download, the id goes into a URL path. */
export function checkAttachment(att: unknown): Attachment {
  if (typeof att !== "object" || att === null || Array.isArray(att)) {
    throw new Error("feed attachment is not an object");
  }
  const { bid, fn, fs, ch, mime } = att as Record<string, unknown>;
  if (typeof bid !== "string" || !POST_ID_RE.test(bid)) {
    throw new Error("feed attachment has a bad id");
  }
  if (
    typeof fn !== "string" ||
    fn === "" ||
    fn === "." ||
    fn === ".." ||
    fn.includes("/") ||
    fn.includes("\\") ||
    fn.includes("\0") ||
    enc.encode(fn).length > POST_MAX_NAME_BYTES
  ) {
    throw new Error(`refusing unsafe filename in feed post: ${String(fn)}`);
  }
  if (!isUint(fs)) throw new Error("feed attachment has a bad size");
  if (typeof ch !== "string" || !HEX64_RE.test(ch)) {
    throw new Error("feed attachment has a bad content hash");
  }
  if (typeof mime !== "string" || enc.encode(mime).length > POST_MAX_MIME_BYTES) {
    throw new Error("feed attachment has a bad media type");
  }
  return { bid, fn, fs, ch, mime };
}

function checkAttachments(raw: readonly unknown[]): Attachment[] {
  if (raw.length > POST_MAX_ATTACHMENTS) {
    throw new Error(`too many attachments (limit ${POST_MAX_ATTACHMENTS})`);
  }
  const atts = raw.map(checkAttachment);
  if (new Set(atts.map((a) => a.bid)).size !== atts.length) {
    throw new Error("feed post repeats an attachment id");
  }
  return atts;
}

export interface SigTranscriptParams {
  feedId: string;
  slotId: string;
  senderMemberId: string;
  senderSigPubHex: string;
  postedAt: number;
  editedAt: number;
  rev: number;
  textSize: number;
  textHash: Uint8Array;
  attachments: Attachment[];
  nonce: Uint8Array;
}

/** Hash the bound-together fields a sender signs over. Each part is 2-byte-len
 * prefixed; the attachment list is a count followed by its fields, never
 * serialized JSON. */
export function feedSigTranscript(p: SigTranscriptParams): Uint8Array {
  const parts: Uint8Array[] = [
    FEED_SIG_DOMAIN,
    enc.encode(p.feedId),
    enc.encode(p.slotId),
    enc.encode(p.senderMemberId),
    hexToBytes(p.senderSigPubHex),
    u64be(p.postedAt),
    u64be(p.editedAt),
    u64be(p.rev),
    u64be(p.textSize),
    p.textHash,
    u64be(p.attachments.length),
  ];
  for (const a of p.attachments) {
    parts.push(enc.encode(a.bid), enc.encode(a.fn), u64be(a.fs), hexToBytes(a.ch), enc.encode(a.mime));
  }
  parts.push(p.nonce);
  let total = 0;
  for (const part of parts) total += 2 + part.length;
  const buf = new Uint8Array(total);
  let off = 0;
  for (const part of parts) {
    buf[off++] = (part.length >>> 8) & 0xff;
    buf[off++] = part.length & 0xff;
    buf.set(part, off);
    off += part.length;
  }
  return sha256(buf);
}

/** Pack a JSON header with a 2-byte length prefix (compact, key order fixed). */
export function feedPackHeader(header: Record<string, unknown>): Uint8Array {
  const raw = enc.encode(JSON.stringify(header));
  if (raw.length > 0xffff) throw new Error("feed header too large");
  const out = new Uint8Array(2 + raw.length);
  out[0] = (raw.length >>> 8) & 0xff;
  out[1] = raw.length & 0xff;
  out.set(raw, 2);
  return out;
}

/** Inverse of feedPackHeader. Returns the parsed header and the trailing body. */
export function feedUnpackHeader(plaintext: Uint8Array): { header: Record<string, unknown>; body: Uint8Array } {
  if (plaintext.length < 2) throw new Error("feed plaintext truncated");
  const n = (plaintext[0] << 8) | plaintext[1];
  if (plaintext.length < 2 + n) throw new Error("feed plaintext truncated");
  let header: unknown;
  try {
    header = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext.subarray(2, 2 + n)));
  } catch (e) {
    throw new Error(`feed header is not valid JSON: ${e}`);
  }
  if (typeof header !== "object" || header === null || Array.isArray(header)) {
    throw new Error("feed header is not a JSON object");
  }
  return { header: header as Record<string, unknown>, body: plaintext.subarray(2 + n) };
}

type Progress = (fraction: number) => void;

/** magic || nonce(12) || mac(32) || ciphertext, encrypt-then-MAC. Encrypts
 * `plaintext` in place. */
async function aeadSeal(
  magic: Uint8Array,
  feedKey: Uint8Array,
  plaintext: Uint8Array,
  nonce: Uint8Array,
  onProgress?: Progress,
): Promise<Uint8Array> {
  const { encKey, macKey } = feedSubkeys(feedKey);
  await streamXorInPlace(encKey, nonce, plaintext, onProgress);
  const mac = hmacSha256(macKey, concat(magic, nonce, plaintext));
  return concat(magic, nonce, mac, plaintext);
}

/** Inverse of aeadSeal. The in-place XOR destroys whatever it is handed, so by
 * default the ciphertext is copied out and the caller's blob is untouched;
 * with `mutateInPlace` (the caller owns the buffer exclusively, as the worker
 * does with a transferred one) it is decrypted where it lies. */
async function aeadOpen(
  magic: Uint8Array,
  feedKey: Uint8Array,
  blob: Uint8Array,
  what: string,
  opts: { mutateInPlace?: boolean; onProgress?: Progress },
): Promise<{ nonce: Uint8Array; plaintext: Uint8Array }> {
  if (blob.length < FEED_HEADER_LEN) throw new Error(`${what} too short`);
  if (!timingSafeEqual(blob.subarray(0, magic.length), magic)) {
    throw new Error(`not a ${what} (bad magic)`);
  }
  let off = magic.length;
  // Copied: the nonce must survive an in-place decrypt of the same buffer.
  const nonce = blob.slice(off, (off += FEED_NONCE_LEN));
  const mac = blob.subarray(off, (off += FEED_MAC_LEN));
  const ciphertext = opts.mutateInPlace ? blob.subarray(off) : blob.slice(off);
  const { encKey, macKey } = feedSubkeys(feedKey);
  const expected = hmacSha256(macKey, concat(magic, nonce, ciphertext));
  if (!timingSafeEqual(expected, mac)) throw new Error(`${what} authentication failed`);
  await streamXorInPlace(encKey, nonce, ciphertext, opts.onProgress);
  return { nonce, plaintext: ciphertext };
}

export interface BlobSealParams {
  feedKey: Uint8Array;
  /** Encrypted in place: the caller must not use it afterwards. */
  data: Uint8Array;
  /** Test/interop hook; production callers omit it. */
  nonce?: Uint8Array;
  onProgress?: Progress;
}

/** Encrypt one attachment. Returns the sealed blob plus the size and SHA-256
 * the post must carry for it. */
export async function blobSeal(p: BlobSealParams): Promise<{ blob: Uint8Array; fs: number; ch: string }> {
  const fs = p.data.length;
  const ch = bytesToHexDigest(sha256(p.data));
  const nonce = p.nonce ?? randomBytes(FEED_NONCE_LEN);
  const blob = await aeadSeal(BLOB_MAGIC, p.feedKey, p.data, nonce, p.onProgress);
  return { blob, fs, ch };
}

export interface BlobOpenParams {
  feedKey: Uint8Array;
  blob: Uint8Array;
  /** The entry of a verified post's `att` list this blob was fetched for. */
  attachment: Pick<Attachment, "fs" | "ch">;
  mutateInPlace?: boolean;
  onProgress?: Progress;
}

/** Decrypt one attachment and check it is the file the post promised. */
export async function blobOpen(p: BlobOpenParams): Promise<Uint8Array> {
  const { plaintext } = await aeadOpen(BLOB_MAGIC, p.feedKey, p.blob, "feed attachment", p);
  if (plaintext.length !== p.attachment.fs) throw new Error("feed attachment size mismatch");
  if (!HEX64_RE.test(p.attachment.ch) || !timingSafeEqual(sha256(plaintext), hexToBytes(p.attachment.ch))) {
    throw new Error("feed attachment content hash mismatch");
  }
  return plaintext;
}

export interface FeedSealParams {
  feedKey: Uint8Array;
  feedId: string;
  slotId: string;
  senderMemberId: string;
  senderSigPrivHex: string;
  senderSigPubHex: string;
  text?: string;
  attachments?: Attachment[];
  /** An edit is the same post sealed again with `rev` one higher, the original
   * `postedAt`, and `editedAt` set. */
  rev?: number;
  postedAt?: number;
  editedAt?: number;
  /** Test/interop hook; production callers omit it. */
  nonce?: Uint8Array;
}

/** Encrypt and authenticate a single feed post. */
export async function feedSeal(p: FeedSealParams): Promise<Uint8Array> {
  // A mismatched (priv, pub) pair would produce a post every receiver silently
  // rejects; fail here, the one place both halves are held.
  if (p.senderSigPubHex !== bytesToHexDigest(ed25519PubFromSeed(hexToBytes(p.senderSigPrivHex)))) {
    throw new Error("feedSeal: sig_pub does not match sig_priv");
  }
  if (!POST_ID_RE.test(p.slotId)) throw new Error("feedSeal: bad slot id");
  const atts = checkAttachments(p.attachments ?? []);
  const rev = p.rev ?? 1;
  const editedAt = p.editedAt ?? 0;
  const when = p.postedAt ?? Math.floor(Date.now() / 1000);
  if (!isUint(rev) || rev < 1 || !isUint(editedAt) || !isUint(when)) {
    throw new Error("feedSeal: bad revision or timestamp");
  }
  const body = enc.encode(p.text ?? "");
  const nonce = p.nonce ?? randomBytes(FEED_NONCE_LEN);
  const textHash = sha256(body);
  const transcript = feedSigTranscript({
    feedId: p.feedId,
    slotId: p.slotId,
    senderMemberId: p.senderMemberId,
    senderSigPubHex: p.senderSigPubHex,
    postedAt: when,
    editedAt,
    rev,
    textSize: body.length,
    textHash,
    attachments: atts,
    nonce,
  });
  const sig = ed25519Sign(transcript, hexToBytes(p.senderSigPrivHex));
  // Key order is part of the format (the CLI's json.dumps emits the same
  // bytes); V8 preserves literal order, and checkAttachment built each entry
  // in bid, fn, fs, ch, mime order.
  const header = {
    v: POST_VERSION,
    fid: p.feedId,
    sid: p.slotId,
    smid: p.senderMemberId,
    sik: p.senderSigPubHex,
    pa: when,
    ea: editedAt,
    rev,
    att: atts,
    fs: body.length,
    ch: bytesToHexDigest(textHash),
    sig: bytesToHexDigest(sig),
  };
  return aeadSeal(FEED_MAGIC, p.feedKey, concat(feedPackHeader(header), body), nonce);
}

export interface FeedOpenParams {
  feedKey: Uint8Array;
  feedId: string;
  blob: Uint8Array;
  /** The slot / revision the caller asked the relay for. Without these checks
   * a relay could answer a request for one post with another validly signed
   * one. */
  expectSlotId?: string;
  expectRev?: number;
  mutateInPlace?: boolean;
}

/** Verify and decrypt a single feed post. Throws on tamper, a bad signature,
 * a malformed header, or a post that is not the one asked for. */
export async function feedOpen(p: FeedOpenParams): Promise<Post> {
  const { nonce, plaintext } = await aeadOpen(FEED_MAGIC, p.feedKey, p.blob, "feed post", p);
  const { header: h, body } = feedUnpackHeader(plaintext);
  if (h.v !== POST_VERSION) throw new Error(`unsupported feed post version: ${String(h.v)}`);
  const { fid, sid, smid, sik, pa, ea, rev, att, fs, ch, sig } = h;
  if (
    typeof fid !== "string" ||
    typeof sid !== "string" ||
    typeof smid !== "string" ||
    typeof sik !== "string" ||
    !isUint(pa) ||
    !isUint(ea) ||
    !isUint(rev) ||
    rev < 1 ||
    !Array.isArray(att) ||
    !isUint(fs) ||
    typeof ch !== "string" ||
    typeof sig !== "string"
  ) {
    throw new Error("feed header has wrong field types");
  }
  if (fid !== p.feedId) throw new Error("feed post belongs to a different feed");
  if (!POST_ID_RE.test(sid)) throw new Error("feed post has a bad slot id");
  if (p.expectSlotId !== undefined && sid !== p.expectSlotId) {
    throw new Error("feed post is not the one asked for (slot mismatch)");
  }
  if (p.expectRev !== undefined && rev !== p.expectRev) {
    throw new Error("feed post is not the revision asked for");
  }
  if (att.length > POST_MAX_ATTACHMENTS) throw new Error("feed post has too many attachments");
  const atts = checkAttachments(att);
  if (fs !== body.length) {
    throw new Error(`feed text size mismatch: header says ${fs}, body has ${body.length}`);
  }
  const actualHash = sha256(body);
  if (!HEX64_RE.test(ch) || !timingSafeEqual(actualHash, hexToBytes(ch))) {
    throw new Error("feed content hash mismatch (body corrupted)");
  }
  if (!HEX_RE.test(sig) || !HEX_RE.test(sik)) throw new Error("feed signature/pubkey not hex");
  if (!isAscii(fid) || !isAscii(smid)) throw new Error("feed header has non-ASCII ids");
  const transcript = feedSigTranscript({
    feedId: p.feedId,
    slotId: sid,
    senderMemberId: smid,
    senderSigPubHex: sik,
    postedAt: pa,
    editedAt: ea,
    rev,
    textSize: fs,
    textHash: actualHash,
    attachments: atts,
    nonce,
  });
  if (!ed25519Verify(transcript, hexToBytes(sig), hexToBytes(sik))) {
    throw new Error("feed sender signature failed");
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    throw new Error("feed post text is not UTF-8");
  }
  return { sid, rev, smid, sik, pa, ea, text, att: atts };
}

/** The tags in a post's text, lower-cased, in order of first appearance. */
export function postTags(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(POST_TAG_RE)) {
    const tag = m[1].replace(/[-/]+$/, "").toLowerCase();
    if (tag && !out.includes(tag)) out.push(tag);
  }
  return out;
}

function randomBytes(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
