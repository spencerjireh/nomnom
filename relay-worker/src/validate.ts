// Shape checks for ids and bodies that arrive in URLs and JSON.

import { MAX_MEMBER_NAME_LEN, type MemberCard } from "./feed-types";

// A feed id is 16 bytes of HKDF output, base64url without padding.
const FEED_ID_RE = /^[A-Za-z0-9_-]{22}$/;
// The auth key is 32 bytes as lowercase hex.
const AUTH_KEY_RE = /^[0-9a-f]{64}$/;
const MEMBER_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
// Post and blob ids are chosen by the client (random, url-safe).
const POST_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const BLOB_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

export function validateFeedId(id: unknown): id is string {
  return typeof id === "string" && FEED_ID_RE.test(id);
}

export function validateAuthKey(key: unknown): key is string {
  return typeof key === "string" && AUTH_KEY_RE.test(key);
}

export function validateMemberId(id: string): boolean {
  return MEMBER_ID_RE.test(id);
}

export function validatePostId(id: string): boolean {
  return POST_ID_RE.test(id);
}

export function validateBlobId(id: string): boolean {
  return BLOB_ID_RE.test(id);
}

export function byteLength(s: string): number {
  return new TextEncoder().encode(s).length;
}

export function isValidCard(card: unknown, expectMemberId?: string): card is MemberCard {
  if (typeof card !== "object" || card === null) return false;
  const c = card as Partial<MemberCard>;
  return (
    typeof c.member_id === "string" &&
    validateMemberId(c.member_id) &&
    (expectMemberId === undefined || c.member_id === expectMemberId) &&
    typeof c.identity_pubkey === "string" &&
    typeof c.name === "string" &&
    c.name.length <= MAX_MEMBER_NAME_LEN
  );
}
