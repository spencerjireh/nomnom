// localStorage persistence. The wire/crypto interop with the CLI is fixed by the
// feed protocol; these local shapes simply mirror the CLI's identity.json /
// feeds.json / known_peers.json for readability. NOTE (accepted tradeoff): the
// Ed25519 seed (sig_priv) and the channel keys live here in plaintext (the
// channel password and the relay secret are never stored), readable
// by any script on this origin — the same trust model as the CLI's
// ~/.config/nomnom files. The app ships a strict CSP and no third-party scripts.
// Posts are cached separately, in IndexedDB (see postStore.ts).

import type { Channel, Identity, PeerStore, ThemePref } from "../types";

const K = {
  identity: "nomnom:identity",
  channel: "nomnom:channel",
  // Legacy multi-feed keys; no longer read, cleared on reset.
  feeds: "nomnom:feeds",
  lastSelectedFeed: "nomnom:lastSelectedFeed",
  peers: "nomnom:peers",
  schema: "nomnom:schema",
  theme: "nomnom:theme",
  draft: "nomnom:draft",
  // No longer written. Listed so `reset` still clears what older versions
  // left behind: the relay secret used to be kept after creating a channel.
  relay: "nomnom:relay",
  railCollapsed: "nomnom:railCollapsed",
} as const;

// Schema 2 = feeds v2 (Ed25519 identity). A schema-1 (legacy DH) identity is
// incompatible and gets discarded on hydrate.
export const SCHEMA = 2;

/** Keep exactly the fields a Channel has: channels saved by earlier versions
 * carry extras (`auto_save`, `last_seq`) that mean nothing now. */
function cleanFeed(x: Channel): Channel {
  return {
    name: x.name,
    feed_id: x.feed_id,
    relay_url: x.relay_url,
    auth_key: x.auth_key,
    feed_key: x.feed_key,
    joined_at: x.joined_at,
    member_id: x.member_id,
    members_cache: Array.isArray(x.members_cache) ? x.members_cache : [],
  };
}

function read<T>(key: string): T | null {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : null;
  } catch (e) {
    // Corrupt JSON means the identity/channel silently vanishes — leave a trace.
    console.warn(`nomnom: ignoring unreadable ${key} in localStorage`, e);
    return null;
  }
}

function write(key: string, value: unknown): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Quota/availability failures are non-fatal — the in-memory store still
    // works for the session; only persistence across reloads is lost.
  }
}

/** True if the stored identity is a usable feeds-v2 (Ed25519) identity. */
function isFeedIdentity(id: unknown): id is Identity {
  return (
    !!id &&
    typeof id === "object" &&
    typeof (id as Identity).sig_priv === "string" &&
    typeof (id as Identity).sig_pub === "string"
  );
}

/** Channel shape check.
 *
 * The key fields are required on purpose. A channel persisted before
 * passwords (it has `feed_token` / `url` instead) points at a feed the relay
 * can no longer serve; loading it would only earn 401s. Rejecting it drops the
 * user to the bootstrap pane, where joining is one password. */
const HEX_KEY = /^[0-9a-f]{64}$/;

function isFeed(f: unknown): f is Channel {
  if (!f || typeof f !== "object") return false;
  const x = f as Channel;
  return (
    typeof x.name === "string" &&
    typeof x.feed_id === "string" &&
    typeof x.relay_url === "string" &&
    typeof x.auth_key === "string" &&
    HEX_KEY.test(x.auth_key) &&
    typeof x.feed_key === "string" &&
    HEX_KEY.test(x.feed_key) &&
    typeof x.member_id === "string" &&
    typeof x.joined_at === "number"
  );
}

export const persistence = {
  loadIdentity: (): Identity | null => {
    if (read<number>(K.schema) !== SCHEMA) return null; // legacy / absent
    const id = read<unknown>(K.identity);
    return isFeedIdentity(id) ? id : null;
  },
  saveIdentity: (id: Identity): void => {
    write(K.identity, id);
    write(K.schema, SCHEMA);
  },

  // The single channel = one stored Channel under `nomnom:channel`. (The legacy
  // multi-feed `nomnom:feeds` array only ever held URL-token feeds, which no
  // relay serves any more, so it is no longer read; reset still clears it.)
  loadChannel: (): Channel | null => {
    const direct = read<unknown>(K.channel);
    return isFeed(direct) ? cleanFeed(direct) : null;
  },
  saveChannel: (feed: Channel | null): void => {
    if (feed === null) {
      try {
        localStorage.removeItem(K.channel);
      } catch {
        // ignore
      }
    } else {
      write(K.channel, feed);
    }
  },

  loadPeers: (): PeerStore => {
    const peers = read<unknown>(K.peers);
    return peers && typeof peers === "object" && !Array.isArray(peers) ? (peers as PeerStore) : {};
  },
  savePeers: (peers: PeerStore): void => write(K.peers, peers),

  // UI preference, not channel state. Anything unexpected means "system".
  loadTheme: (): ThemePref => {
    const t = read<unknown>(K.theme);
    return t === "light" || t === "dark" ? t : "system";
  },
  saveTheme: (theme: ThemePref): void => write(K.theme, theme),

  /** The text in the composer, kept so a reload or a closed tab does not lose
   * a half-written note. Plain text, like the post cache; cleared on post,
   * leave and reset. */
  loadDraft: (): string => {
    const d = read<unknown>(K.draft);
    return typeof d === "string" ? d : "";
  },
  saveDraft: (text: string): void => {
    if (text !== "") return write(K.draft, text);
    try {
      localStorage.removeItem(K.draft);
    } catch {
      // ignore
    }
  },

  reset: (): void => {
    for (const key of Object.values(K)) {
      try {
        localStorage.removeItem(key);
      } catch {
        // ignore
      }
    }
  },
};
