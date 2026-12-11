import type { Identity } from "./crypto/identity";
import type { Attachment } from "./crypto/feeds";

export type { Identity };

/** A relay and its secret. The secret gates creating a channel and nothing
 * else; it is typed once for that and never stored. */
export interface RelayConfig {
  url: string;
  secret: string;
}

/** Light, dark, or whatever the system is set to. */
export type ThemePref = "system" | "light" | "dark";

/** A member of a feed, as carried in a member card / roster entry. */
export interface Member {
  member_id: string;
  identity_pubkey: string; // Ed25519 sig pubkey, hex
  name: string;
  joined_at?: number;
}

/** The channel this device is on. Shape mirrors the CLI's feeds.json: the relay
 * it lives on and the keys its password derives to (hex; the password itself is
 * never stored). `auth_key` signs requests to the relay, `feed_key` seals and
 * opens posts; they are not interchangeable. How far this device has read is
 * not here: it lives with the post cache (state/postStore), so the two can
 * never disagree. */
export interface Channel {
  name: string; // local nickname
  feed_id: string;
  relay_url: string; // origin, e.g. https://relay.example.com
  auth_key: string; // 32 bytes hex
  feed_key: string; // 32 bytes hex
  joined_at: number;
  member_id: string; // this device's id within the feed
  members_cache: Member[];
}

/**
 * A device identity this one has seen on the channel, keyed by Ed25519 sig_pub.
 * Recorded silently (a channel is one person's own devices; there is no prompt). Mirrors the CLI's
 * known_peers.json v2 records (id `feed-<sig_pub16>`).
 */
export interface PeerPin {
  name: string;
  sig_pub: string;
  first_seen: number;
  nickname?: string;
}

export type PeerStore = Record<string, PeerPin>; // peerId -> pin

/** Progress callback: overall fraction in [0, 1]. */
export type OnProgress = (fraction: number) => void;

/**
 * A post as the feed shows it and the cache stores it: the verified contents
 * of its newest revision, plus what the relay says about it.
 */
export interface FeedPost {
  sid: string; // post id: the post's identity, stable across edits
  rev: number; // revision, 1 = as first posted
  seq: number; // the relay's change counter when this post last changed
  smid: string; // author's member id
  sik: string; // author's signing key, hex
  senderName: string; // author's device name when the post was read
  pa: number; // posted-at, unix seconds
  ea: number; // edited-at, unix seconds; 0 = never edited
  text: string; // markdown
  att: Attachment[];
  pinned: boolean;
}

/** A post being published from this device: shown in the feed with a progress
 * bar until the relay has it, or with an error if it failed. */
/** A post written here that the relay does not have yet, as the feed shows
 * it. `queued` = behind another post; `sending` = going out now; `waiting` =
 * could not reach the relay, will retry by itself; `failed` = the relay said
 * no, and it stays until retried or discarded. */
export interface PendingPost {
  id: string;
  text: string;
  files: { name: string; size: number }[];
  at: number; // epoch ms
  state: "queued" | "sending" | "waiting" | "failed";
  progress: number; // 0..1, while sending
  error?: string;
}

/** A file waiting in the outbox. `data` is the File the user picked; the
 * browser can keep one in IndexedDB without reading it into memory. */
export interface OutboxFile {
  name: string;
  size: number;
  mime: string;
  data: Blob;
}

/** A post waiting to go out, as kept on disk. The post id is chosen when the
 * post is written, not when it is sent, so sending twice cannot publish twice. */
export interface OutboxEntry {
  id: string;
  postId: string;
  text: string;
  files: OutboxFile[];
  at: number; // epoch ms
  /** Send attempts so far. */
  tries: number;
}

/** The synthetic global pin id for an Ed25519 identity (matches CLI `_feed_peer_id`). */
export function feedPeerId(sigPubHex: string): string {
  return `feed-${sigPubHex.slice(0, 16)}`;
}
