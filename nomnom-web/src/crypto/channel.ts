// Channel password -> keys. A byte-exact port of nomnom.py `_derive_channel`.
//
// The password is the only credential. scrypt stretches it (salted with the
// relay's host, so the same password on another relay is another channel) into
// a 32-byte root, and HKDF splits the root three ways:
//
//   feedId   public: the channel's address, present in every request path
//   authKey  shared with the relay at creation; signs every request
//   feedKey  never leaves the devices; seals and opens posts
//
// Nothing the relay holds (feedId, authKey) leads back to feedKey or the
// password except by guessing passwords through scrypt.
//
// Every constant and normalisation step here fixes where a channel lives:
// changing one moves every channel. The fixtures in test/fixtures pin them
// against the CLI.

import { scrypt, scryptAsync } from "@noble/hashes/scrypt";
import {
  CHANNEL_AUTH_INFO,
  CHANNEL_ENC_INFO,
  CHANNEL_ID_INFO,
  CHANNEL_MIN_PASSWORD,
  CHANNEL_SALT_PREFIX,
  CHANNEL_SCRYPT_N,
  CHANNEL_SCRYPT_P,
  CHANNEL_SCRYPT_R,
} from "./constants";
import { hkdf } from "./hkdf";

const enc = new TextEncoder();
const EMPTY = new Uint8Array(0);

export interface ChannelKeys {
  feedId: string;
  authKey: Uint8Array;
  feedKey: Uint8Array;
}

/** Give a typed relay address a scheme and drop trailing slashes. */
export function normalizeRelayUrl(raw: string): string {
  const u = raw.trim().replace(/\/+$/, "");
  if (!u) throw new Error("relay address must not be empty");
  return /^https?:\/\//i.test(u) ? u : `https://${u}`;
}

/** The relay's `host[:port]`, lowercased, default port dropped. This string
 * salts the stretch, so it must match the CLI's `_canonical_relay_host`. */
export function canonicalRelayHost(relayUrl: string): string {
  let url: URL;
  try {
    url = new URL(relayUrl);
  } catch {
    throw new Error(`invalid relay address: ${relayUrl}`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("relay address must be http(s)");
  }
  return url.host.toLowerCase();
}

/** NFKC-normalise and length-check a password. Never trimmed. */
export function normalizePassword(password: string): string {
  const norm = password.normalize("NFKC");
  if ([...norm].length < CHANNEL_MIN_PASSWORD) {
    throw new Error(`channel password must be at least ${CHANNEL_MIN_PASSWORD} characters.`);
  }
  return norm;
}

function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function split(root: Uint8Array): ChannelKeys {
  return {
    feedId: b64url(hkdf(EMPTY, root, CHANNEL_ID_INFO, 16)),
    authKey: hkdf(EMPTY, root, CHANNEL_AUTH_INFO, 32),
    feedKey: hkdf(EMPTY, root, CHANNEL_ENC_INFO, 32),
  };
}

function scryptInput(password: string, relayUrl: string): { pw: Uint8Array; salt: Uint8Array } {
  const pw = enc.encode(normalizePassword(password));
  const host = enc.encode(canonicalRelayHost(relayUrl));
  const salt = new Uint8Array(CHANNEL_SALT_PREFIX.length + host.length);
  salt.set(CHANNEL_SALT_PREFIX, 0);
  salt.set(host, CHANNEL_SALT_PREFIX.length);
  return { pw, salt };
}

const PARAMS = { N: CHANNEL_SCRYPT_N, r: CHANNEL_SCRYPT_R, p: CHANNEL_SCRYPT_P, dkLen: 32 };

/**
 * Derive a channel's keys. Takes on the order of a second in pure JS, so it
 * yields to the event loop and reports progress; run it in the crypto worker.
 */
export async function deriveChannelKeys(
  password: string,
  relayUrl: string,
  onProgress?: (fraction: number) => void,
): Promise<ChannelKeys> {
  const { pw, salt } = scryptInput(password, relayUrl);
  return split(await scryptAsync(pw, salt, { ...PARAMS, onProgress }));
}

/** Blocking variant, for tests and fixtures. */
export function deriveChannelKeysSync(password: string, relayUrl: string): ChannelKeys {
  const { pw, salt } = scryptInput(password, relayUrl);
  return split(scrypt(pw, salt, PARAMS));
}
