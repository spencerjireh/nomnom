import type { Identity } from "./crypto/identity";
import type { Attachment } from "./crypto/feeds";

export type { Identity };

export interface RelayConfig {
  url: string;
  secret: string;
}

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
 * opens posts; they are not interchangeable. Plus a local-only `auto_save` toggle: when true, received files decrypt
 * straight to disk; when false (the safe default) they hold in the timeline
 * awaiting an explicit [save] / [discard]. `last_seq` is the relay's monotonic
 * post cursor: the highest seq this device has processed. */
export interface Feed {
  name: string; // local nickname
  feed_id: string;
  relay_url: string; // origin, e.g. https://relay.example.com
  auth_key: string; // 32 bytes hex
  feed_key: string; // 32 bytes hex
  joined_at: number;
  member_id: string; // this device's id within the feed
  members_cache: Member[];
  last_seq: number;
  auto_save: boolean;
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

/** Progress callback: overall fraction in [0, 1]. Rendered on timeline rows. */
export type OnProgress = (fraction: number) => void;

/** A row in a feed's session timeline: one piece of a post, either its text
 * (shown as `message.txt`) or one of its attached files. A post with text and
 * two files is three rows sharing a `slot_id`. `body` stays attached across
 * held → saved so view/copy/re-save keep working after a download; discarding
 * removes the row (and with it the bytes). */
export type TimelineKind = "send" | "receive";
export type TimelineStatus =
  | "in_flight"   // send: still encrypting/uploading
  | "served"      // send: delivered
  | "saved"       // receive: written to Downloads (or already-trusted auto-save)
  | "held"        // receive: decrypted, waiting for the user to save or discard
  | "failed";     // send: error

export interface TimelineEntry {
  id: string;
  kind: TimelineKind;
  name: string;
  bytes: number;
  at: number; // epoch ms
  status: TimelineStatus;
  peerName?: string;   // receive only
  recipients?: number; // send only
  progress?: number;   // 0..1, for in_flight sends
  error?: string;      // failed sends
  body?: ArrayBuffer;  // receive only; present from "held" through "saved"
  slot_id?: string;    // the post's id on the relay. Set on every relay-backed
                       // row (send and receive); absent only on in-flight or
                       // failed sends. Lets [delete] target the post.
  att?: Attachment;    // set when the row is an attached file: what the post
                       // signed about it, so the bytes can be fetched (and
                       // checked) lazily on save.
}

/** The synthetic global pin id for an Ed25519 identity (matches CLI `_feed_peer_id`). */
export function feedPeerId(sigPubHex: string): string {
  return `feed-${sigPubHex.slice(0, 16)}`;
}
