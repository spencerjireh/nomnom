// localStorage persistence. The wire/crypto interop with the CLI is fixed by the
// feed protocol; these local shapes simply mirror the CLI's identity.json /
// feeds.json / known_peers.json for readability. NOTE (accepted tradeoff): the
// Ed25519 seed (sig_priv), the channel keys and the relay secret live here in
// plaintext (the channel password itself is never stored), readable
// by any script on this origin — the same trust model as the CLI's
// ~/.config/nomnom files. The app ships a strict CSP and no third-party scripts.
// File payloads are NEVER persisted (they stay in memory during a transfer).

import type { Feed, Identity, PeerStore, RelayConfig } from "../types";

const K = {
  identity: "nomnom:identity",
  relay: "nomnom:relay",
  channel: "nomnom:channel",
  // Legacy multi-feed keys; no longer read, cleared on reset.
  feeds: "nomnom:feeds",
  lastSelectedFeed: "nomnom:lastSelectedFeed",
  peers: "nomnom:peers",
  schema: "nomnom:schema",
  railCollapsed: "nomnom:railCollapsed",
} as const;

// Schema 2 = feeds v2 (Ed25519 identity). A schema-1 (legacy DH) identity is
// incompatible and gets discarded on hydrate. Adding per-feed `auto_save` is
// not a schema bump — missing fields are filled with safe defaults on load.
export const SCHEMA = 2;

function withAutoSave(raw: Omit<Feed, "auto_save"> & { auto_save?: boolean }): Feed {
  return { ...(raw as Feed), auto_save: raw.auto_save === true };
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

/** Tolerant feed shape check: requires the wire fields, leaves `auto_save`
 * optional so feeds saved before the toggle existed load cleanly.
 *
 * The key fields are required on purpose. A channel persisted before
 * passwords (it has `feed_token` / `url` instead) points at a feed the relay
 * can no longer serve; loading it would only earn 401s. Rejecting it drops the
 * user to the bootstrap pane, where joining is one password. */
const HEX_KEY = /^[0-9a-f]{64}$/;

function isFeed(f: unknown): f is Omit<Feed, "auto_save"> & { auto_save?: boolean } {
  if (!f || typeof f !== "object") return false;
  const x = f as Feed;
  return (
    typeof x.name === "string" &&
    typeof x.feed_id === "string" &&
    typeof x.relay_url === "string" &&
    typeof x.auth_key === "string" &&
    HEX_KEY.test(x.auth_key) &&
    typeof x.feed_key === "string" &&
    HEX_KEY.test(x.feed_key) &&
    typeof x.member_id === "string" &&
    typeof x.joined_at === "number" &&
    typeof x.last_seq === "number"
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

  loadRelay: (): RelayConfig | null => read<RelayConfig>(K.relay),
  saveRelay: (cfg: RelayConfig): void => write(K.relay, cfg),

  // The single channel = one stored Feed under `nomnom:channel`. (The legacy
  // multi-feed `nomnom:feeds` array only ever held URL-token feeds, which no
  // relay serves any more, so it is no longer read; reset still clears it.)
  loadChannel: (): Feed | null => {
    const direct = read<unknown>(K.channel);
    return isFeed(direct) ? withAutoSave(direct) : null;
  },
  saveChannel: (feed: Feed | null): void => {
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

  loadPeers: (): PeerStore => read<PeerStore>(K.peers) ?? {},
  savePeers: (peers: PeerStore): void => write(K.peers, peers),

  // UI preference, not channel state: whether the left rail is hidden.
  loadRailCollapsed: (): boolean => read<boolean>(K.railCollapsed) === true,
  saveRailCollapsed: (collapsed: boolean): void => write(K.railCollapsed, collapsed),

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
