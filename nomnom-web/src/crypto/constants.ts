// Protocol constants — copied verbatim from nomnom.py. These must NOT drift; the
// cross-language fixtures in test/ assert byte-for-byte agreement with the CLI.

// --- relay HMAC auth (feed minting) ---
export const RELAY_AUTH_PREFIX = "NMNM-HMAC-SHA256 ";

// --- feed posts (NMNF) ---
// Per-post AEAD + Ed25519 sender signature. Wire layout of a sealed post:
// magic(5) | nonce(12) | mac(32) | ciphertext. The feed key comes from the
// channel password (see channel.ts); both clients must agree byte-for-byte.
// (nomnom.py _FEED_* constants.)
export const FEED_MAGIC = new Uint8Array([0x4e, 0x4d, 0x4e, 0x46, 0x01]); // b"NMNF\x01"
export const FEED_NONCE_LEN = 12;
export const FEED_MAC_LEN = 32;
export const FEED_HEADER_LEN = FEED_MAGIC.length + FEED_NONCE_LEN + FEED_MAC_LEN; // 49
export const FEED_ENC_INFO = utf8("nomnom-feed-enc");
export const FEED_MAC_INFO = utf8("nomnom-feed-mac");
export const FEED_SIG_DOMAIN = utf8("nomnom-feed-sig-v2");
// An attachment travels as its own sealed blob (same keys, its own magic) so a
// post's text can be read without downloading its files.
export const BLOB_MAGIC = new Uint8Array([0x4e, 0x4d, 0x4e, 0x42, 0x01]); // b"NMNB\x01"
export const POST_VERSION = 2;
export const POST_MAX_ATTACHMENTS = 32;
export const POST_MAX_NAME_BYTES = 255;
export const POST_MAX_MIME_BYTES = 127;
export const POST_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
// A tag is `#` + a letter + letters/digits/`_`/`-`/`/`, not glued to the end of
// a word, URL fragment or HTML entity. ASCII only, so both clients agree
// without sharing Unicode tables. (nomnom.py _POST_TAG_RE.)
export const POST_TAG_RE =
  /(?<![A-Za-z0-9_#&/])#([A-Za-z][A-Za-z0-9_/-]{0,63})(?![A-Za-z0-9_/-]|[^\x00-\x7f])/g;
export const FEED_AUTH_PREFIX = "NMNM-FEEDKEY-SHA256 ";
export const FEED_NICKNAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

// --- channel password -> keys (nomnom.py _CHANNEL_* constants) ---
export const CHANNEL_SALT_PREFIX = utf8("nomnom-channel-v1|");
export const CHANNEL_SCRYPT_N = 2 ** 16;
export const CHANNEL_SCRYPT_R = 8;
export const CHANNEL_SCRYPT_P = 1;
export const CHANNEL_ID_INFO = utf8("nomnom-channel-id");
export const CHANNEL_AUTH_INFO = utf8("nomnom-auth");
export const CHANNEL_ENC_INFO = utf8("nomnom-enc-root");
export const CHANNEL_MIN_PASSWORD = 8; // code points, after NFKC

function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}
