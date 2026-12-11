// Single zustand store. Chosen over Context+reducers because worker progress
// ticks are high-frequency (selectors re-render only the panel that cares), the
// slices are read across components, and the orchestration layer runs OUTSIDE
// React and needs imperative get()/set().
//
// nomnom has exactly one "channel" (a single permanent feed shared across the
// user's own devices), so the store holds a `channel` singleton and that
// channel's posts, not a list of feeds. Posts here mirror the IndexedDB cache
// (postStore.ts); actions.ts keeps the two in step.

import { create } from "zustand";
import { persistence } from "./persistence";
import { applyTheme } from "../theme";
import { generateIdentity } from "../crypto/identity";
import { cryptoClient } from "../worker/cryptoClient";
import type { PostChanges } from "./postStore";
import type { LinkState } from "../relay/feed-client";
import {
  feedPeerId,
  type Channel,
  type FeedPost,
  type Identity,
  type PeerStore,
  type PendingPost,
  type ThemePref,
} from "../types";

/** The post going out right now, if any: which pending row it is, and the
 * handle that cancels it. Its progress and errors live on the row. */
interface PostingSlice {
  sending: string | null;
  abort: AbortController | null;
}

const NOT_POSTING: PostingSlice = {
  sending: null,
  abort: null,
};

interface Store {
  identity: Identity | null;
  channel: Channel | null;
  peers: PeerStore;
  theme: ThemePref;
  posting: PostingSlice;
  /** The channel's posts, by id. */
  posts: Record<string, FeedPost>;
  /** Posts on their way out, newest first. Mirrors the outbox on disk. */
  pending: PendingPost[];
  /** Where the live connection to the relay stands. Session only. */
  link: LinkState;
  /** Set when a newer version of the app has been downloaded: call it to
   * switch to that version (the page reloads). */
  applyUpdate: (() => void) | null;
  /** False until the cached posts have been read, so the feed can tell
   * "nothing yet" from "still loading". */
  postsLoaded: boolean;
  /** Why the channel is not live right now (the relay no longer has it, or is
   * throttling this network), for the banner above the feed. Session only. */
  channelError: string | null;

  hydrate: () => void;
  setName: (name: string) => void;
  setTheme: (theme: ThemePref) => void;

  // channel
  setChannel: (feed: Channel) => void;
  patchChannel: (patch: Partial<Channel>) => void;
  setChannelError: (message: string | null) => void;
  setLink: (link: LinkState) => void;
  setApplyUpdate: (apply: (() => void) | null) => void;
  leaveChannel: () => void;

  // seen-device pins (keyed by Ed25519 sig_pub)
  isPinned: (sigPub: string) => boolean;
  pinPeer: (sigPub: string, name: string) => void;
  forgetPeer: (peerId: string) => void;
  renamePeer: (peerId: string, nickname: string) => void;

  beginSend: (id: string, abort: AbortController) => void;
  endSend: () => void;

  // posts
  /** Replace the posts wholesale (the cache was just read). */
  setPosts: (posts: FeedPost[]) => void;
  /** Apply one sync step or one local change. */
  applyPostChanges: (changes: PostChanges) => void;
  setPending: (posts: PendingPost[]) => void;
  addPending: (post: PendingPost) => void;
  patchPending: (id: string, patch: Partial<PendingPost>) => void;
  removePending: (id: string) => void;

  factoryReset: () => void;
}

export const useStore = create<Store>((set, get) => {
  const persistChannel = () => persistence.saveChannel(get().channel);

  return {
    identity: null,
    channel: null,
    peers: {},
    theme: "system",
    posting: NOT_POSTING,
    posts: {},
    pending: [],
    postsLoaded: false,
    channelError: null,
    link: "connecting",
    applyUpdate: null,

    hydrate: () => {
      let identity = persistence.loadIdentity();
      if (!identity) {
        identity = generateIdentity();
        persistence.saveIdentity(identity);
      }
      set({
        identity,
        channel: persistence.loadChannel(),
        peers: persistence.loadPeers(),
        theme: persistence.loadTheme(),
      });
    },

    setName: (name) => {
      const id = get().identity;
      if (!id) return;
      const next = { ...id, name };
      persistence.saveIdentity(next);
      set({ identity: next });
    },

    setTheme: (theme) => {
      persistence.saveTheme(theme);
      applyTheme(theme);
      set({ theme });
    },

    // --- channel ---

    setChannel: (feed) => {
      // Joining a different channel drops the previous one's posts.
      const replacing = get().channel?.feed_id !== feed.feed_id;
      set(
        replacing
          ? {
              channel: feed,
              posts: {},
              pending: [],
              postsLoaded: false,
              channelError: null,
              link: "connecting",
            }
          : { channel: feed },
      );
      persistChannel();
    },

    patchChannel: (patch) => {
      const cur = get().channel;
      if (!cur) return;
      set({ channel: { ...cur, ...patch } });
      persistChannel();
    },

    setChannelError: (message) => {
      if (get().channelError !== message) set({ channelError: message });
    },

    setLink: (link) => {
      if (get().link !== link) set({ link });
    },

    setApplyUpdate: (applyUpdate) => set({ applyUpdate }),

    leaveChannel: () => {
      persistence.saveDraft("");
      set({
        channel: null,
        posts: {},
        pending: [],
        postsLoaded: false,
        channelError: null,
        link: "connecting",
      });
      persistChannel();
    },

    // --- seen-device pins ---

    isPinned: (sigPub) => get().peers[feedPeerId(sigPub)]?.sig_pub === sigPub,

    pinPeer: (sigPub, name) => {
      const peers = { ...get().peers };
      const existing = Object.entries(peers).find(([, p]) => p.sig_pub === sigPub);
      if (existing) {
        const [id, rec] = existing;
        peers[id] = { ...rec, name };
      } else {
        peers[feedPeerId(sigPub)] = {
          name,
          sig_pub: sigPub,
          first_seen: Math.floor(Date.now() / 1000),
        };
      }
      persistence.savePeers(peers);
      set({ peers });
    },

    forgetPeer: (peerId) => {
      const peers = { ...get().peers };
      delete peers[peerId];
      persistence.savePeers(peers);
      set({ peers });
    },

    renamePeer: (peerId, nickname) => {
      const peers = { ...get().peers };
      const rec = peers[peerId];
      if (!rec) return;
      peers[peerId] = { ...rec, nickname };
      persistence.savePeers(peers);
      set({ peers });
    },

    // --- posting ---

    beginSend: (id, abort) => set({ posting: { sending: id, abort } }),

    endSend: () => set({ posting: NOT_POSTING }),

    // --- posts ---

    setPosts: (posts) =>
      set({ posts: Object.fromEntries(posts.map((p) => [p.sid, p])), postsLoaded: true }),

    applyPostChanges: (c) => {
      if (!c.put?.length && !c.remove?.length) return;
      set((s) => {
        const posts = { ...s.posts };
        for (const p of c.put ?? []) posts[p.sid] = p;
        for (const sid of c.remove ?? []) delete posts[sid];
        return { posts };
      });
    },

    setPending: (pending) => set({ pending }),

    addPending: (post) => set((s) => ({ pending: [post, ...s.pending] })),

    patchPending: (id, patch) =>
      set((s) => ({ pending: s.pending.map((p) => (p.id === id ? { ...p, ...patch } : p)) })),

    removePending: (id) => set((s) => ({ pending: s.pending.filter((p) => p.id !== id) })),

    factoryReset: () => {
      // Stop a post that is on its way out first, so its abort controller and
      // worker thread don't leak past the reset.
      get().posting.abort?.abort();
      cryptoClient.cancel();
      persistence.reset();
      const identity = generateIdentity();
      persistence.saveIdentity(identity);
      applyTheme("system");
      set({
        identity,
        channel: null,
        peers: {},
        theme: "system",
        posting: NOT_POSTING,
        posts: {},
        pending: [],
        postsLoaded: false,
        channelError: null,
        link: "connecting",
      });
    },
  };
});
