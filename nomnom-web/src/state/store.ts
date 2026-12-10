// Single zustand store. Chosen over Context+reducers because worker progress
// ticks are high-frequency (selectors re-render only the panel that cares), the
// slices are read across components, and the orchestration layer runs OUTSIDE
// React and needs imperative get()/set().
//
// nomnom has exactly one "channel" — a single permanent feed shared across the
// user's own devices — so the store holds a `channel` singleton and one flat
// session `timeline`, not a list of feeds.

import { create } from "zustand";
import { persistence } from "./persistence";
import { generateIdentity } from "../crypto/identity";
import { cryptoClient } from "../worker/cryptoClient";
import {
  feedPeerId,
  type Feed,
  type Identity,
  type PeerStore,
  type RelayConfig,
  type TimelineEntry,
} from "../types";

/** Explicit user-driven send in flight. Per-file progress/errors live on the
 * timeline rows; this slice only gates the composer and owns the abort. */
interface TransferSlice {
  sending: boolean;
  abort: AbortController | null;
}

const IDLE_TRANSFER: TransferSlice = {
  sending: false,
  abort: null,
};

interface Store {
  identity: Identity | null;
  relay: RelayConfig | null;
  channel: Feed | null;
  peers: PeerStore;
  transfer: TransferSlice;
  /** The channel's session timeline. In-memory only — never persisted. */
  timeline: TimelineEntry[];
  /** Why the channel is not live right now (the relay no longer has it, or is
   * throttling this network), for the banner above the timeline. Session only. */
  channelError: string | null;

  hydrate: () => void;
  setName: (name: string) => void;
  setRelay: (cfg: RelayConfig) => void;

  // channel
  setChannel: (feed: Feed) => void;
  patchChannel: (patch: Partial<Feed>) => void;
  setAutoSave: (autoSave: boolean) => void;
  setChannelError: (message: string | null) => void;
  leaveChannel: () => void;

  // seen-device pins (keyed by Ed25519 sig_pub)
  isPinned: (sigPub: string) => boolean;
  pinPeer: (sigPub: string, name: string) => void;
  forgetPeer: (peerId: string) => void;
  renamePeer: (peerId: string, nickname: string) => void;

  beginSend: (abort: AbortController) => void;
  endSend: () => void;

  // timeline
  appendTimeline: (entry: TimelineEntry) => void;
  patchTimelineEntry: (id: string, patch: Partial<TimelineEntry>) => void;
  removeTimelineEntry: (id: string) => void;
  /** Drop every row backed by this relay post (a `deleted` frame, or our own
   * delete landing). Rows without a slot_id are untouched. */
  removeTimelineEntryBySlot: (slotId: string) => void;
  /** Swap in the load-time history rebuild, preserving any live-only rows (an
   * in-flight or failed user send) the relay can't reconstruct. */
  rebuildTimeline: (rows: TimelineEntry[]) => void;

  factoryReset: () => void;
}

/** True while an explicit user-driven send is in flight. The ambient receive
 * watch never sets this — it must not lock the composer. */
export const useSending = (): boolean => useStore((s) => s.transfer.sending);

export const useStore = create<Store>((set, get) => {
  const persistChannel = () => persistence.saveChannel(get().channel);

  return {
    identity: null,
    relay: null,
    channel: null,
    peers: {},
    transfer: IDLE_TRANSFER,
    timeline: [],
    channelError: null,

    hydrate: () => {
      let identity = persistence.loadIdentity();
      if (!identity) {
        identity = generateIdentity();
        persistence.saveIdentity(identity);
      }
      set({
        identity,
        relay: persistence.loadRelay(),
        channel: persistence.loadChannel(),
        peers: persistence.loadPeers(),
      });
    },

    setName: (name) => {
      const id = get().identity;
      if (!id) return;
      const next = { ...id, name };
      persistence.saveIdentity(next);
      set({ identity: next });
    },

    setRelay: (cfg) => {
      persistence.saveRelay(cfg);
      set({ relay: cfg });
    },

    // --- channel ---

    setChannel: (feed) => {
      // Re-pairing to a different channel clears the previous timeline.
      const replacing = get().channel?.feed_id !== feed.feed_id;
      set({
        channel: feed,
        timeline: replacing ? [] : get().timeline,
        channelError: replacing ? null : get().channelError,
      });
      persistChannel();
    },

    patchChannel: (patch) => {
      const cur = get().channel;
      if (!cur) return;
      set({ channel: { ...cur, ...patch } });
      persistChannel();
    },

    setAutoSave: (autoSave) => get().patchChannel({ auto_save: autoSave }),

    setChannelError: (message) => {
      if (get().channelError !== message) set({ channelError: message });
    },

    leaveChannel: () => {
      set({ channel: null, timeline: [], channelError: null });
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

    // --- transfer ---

    beginSend: (abort) => set({ transfer: { sending: true, abort } }),

    endSend: () => set({ transfer: IDLE_TRANSFER }),

    // --- timeline ---

    appendTimeline: (entry) =>
      set((s) => ({ timeline: [entry, ...s.timeline] })),

    patchTimelineEntry: (id, patch) =>
      set((s) => ({
        timeline: s.timeline.map((r) => (r.id === id ? { ...r, ...patch } : r)),
      })),

    removeTimelineEntry: (id) =>
      set((s) => ({ timeline: s.timeline.filter((r) => r.id !== id) })),

    removeTimelineEntryBySlot: (slotId) =>
      set((s) => ({ timeline: s.timeline.filter((r) => r.slot_id !== slotId) })),

    // The rebuild computes the full history from the relay and swaps it in
    // near-atomically. But a user-driven send appended while the async sweep was
    // in flight lives ONLY in this timeline (its slot wasn't in the relay list
    // yet, and its client-generated id has no relay twin), so a wholesale
    // replace would silently drop it. Keep those in-flight send rows above the
    // rebuilt history; everything else is relay-derived and safe to replace.
    // A *failed* send is deliberately NOT kept: if its PUT never committed the
    // post is genuinely absent, and if it did commit the rebuild already
    // reconstructs it as a served row — keeping it would duplicate that post.
    // In-memory only, like the rest of the timeline.
    rebuildTimeline: (rows) =>
      set((s) => {
        const liveOnly = s.timeline.filter(
          (r) => r.kind === "send" && r.status === "in_flight",
        );
        return { timeline: [...liveOnly, ...rows] };
      }),

    factoryReset: () => {
      // Tear down any in-flight transfer first so its abort controller and
      // worker thread don't leak past the reset.
      get().transfer.abort?.abort();
      cryptoClient.cancel();
      persistence.reset();
      const identity = generateIdentity();
      persistence.saveIdentity(identity);
      set({
        identity,
        relay: null,
        channel: null,
        peers: {},
        transfer: IDLE_TRANSFER,
        timeline: [],
        channelError: null,
      });
    },
  };
});
