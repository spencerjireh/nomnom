// Framework-free channel actions: create (mint), join, leave, and the roster
// refresh that records newly-seen devices. Mirror nomnom.py cmd_init /
// _join_channel / _refresh_roster. The UI layer wires these to the store;
// nothing here touches React.
//
// Deriving keys from the password is the caller's job (it runs in the crypto
// worker); these take the derived keys, so the password never reaches here.

import { FeedClient, mintFeed } from "../relay/feed-client";
import { hexToBytes } from "../crypto/hex";
import { randomHex } from "../util/ids";
import type { DerivedChannel } from "../worker/protocol";
import type { Feed, Identity, Member, RelayConfig } from "../types";

/** How a newly-seen device gets recorded. A channel is one person's own
 * devices, all holding its password, so there is no prompt: just a pin. */
export interface PinHooks {
  isPinned: (sigPub: string) => boolean;
  pinPeer: (sigPub: string, name: string) => void;
}

/** Keys + signed-request client for a stored Feed. `authKey` signs requests to
 * the relay; `feedKeyHex` is what the crypto worker seals and opens posts
 * with. They are different keys and must not be swapped. */
export interface FeedContext {
  feed: Feed;
  identity: Identity;
  authKey: Uint8Array;
  feedKeyHex: string;
  client: FeedClient;
}

export function feedContext(feed: Feed, identity: Identity): FeedContext {
  return {
    feed,
    identity,
    authKey: hexToBytes(feed.auth_key),
    feedKeyHex: feed.feed_key,
    client: new FeedClient(feed.relay_url),
  };
}

function memberCard(identity: Identity, memberId: string): Member {
  return { member_id: memberId, identity_pubkey: identity.sig_pub, name: identity.name };
}

/**
 * Record one member's identity if it is new. Skips self and identities
 * already in `known`; every identity it considers is added to `known`.
 * Never blocks delivery: validly-signed posts are always delivered.
 */
export function pinMember(m: Member, ctx: FeedContext, hooks: PinHooks, known: Set<string>): void {
  if (!m || m.member_id === ctx.feed.member_id) return;
  const sigPub = m.identity_pubkey;
  if (!sigPub || known.has(sigPub)) return;
  known.add(sigPub);
  if (!hooks.isPinned(sigPub)) hooks.pinPeer(sigPub, m.name || "(no name)");
}

/** Identities the feed's cached roster already vouched for. */
export function knownIdentities(feed: Feed): Set<string> {
  return new Set((feed.members_cache ?? []).map((m) => m.identity_pubkey));
}

/**
 * Fetch the live roster and pin any newly-seen identities. `known` defaults
 * to the cached roster; a long-lived caller passes its own set so later
 * member frames share it.
 */
export async function refreshRoster(
  ctx: FeedContext,
  hooks: PinHooks,
  signal?: AbortSignal,
  known: Set<string> = knownIdentities(ctx.feed),
): Promise<Member[]> {
  const roster = await ctx.client.listMembers(ctx.feed.feed_id, ctx.authKey, { signal });
  for (const m of roster) pinMember(m, ctx, hooks, known);
  return roster;
}

function newFeed(
  name: string,
  relayUrl: string,
  keys: DerivedChannel,
  memberId: string,
  joinedAt: number,
  members: Member[],
): Feed {
  return {
    name,
    feed_id: keys.feedId,
    relay_url: new URL(relayUrl).origin,
    auth_key: keys.authKeyHex,
    feed_key: keys.feedKeyHex,
    joined_at: joinedAt,
    member_id: memberId,
    members_cache: members,
    last_seq: 0,
    auto_save: false,
  };
}

export interface OpenFeedParams {
  identity: Identity;
  relay: RelayConfig;
  /** Derived from the channel password against `relay.url`. */
  keys: DerivedChannel;
  name: string;
  signal?: AbortSignal;
}

/** Create the channel these keys name on the configured relay (owner only:
 * needs the relay secret). Rejects with a 409 `feed-exists` RelayError if a
 * channel with this password is already there. */
export async function openFeed(p: OpenFeedParams): Promise<Feed> {
  const memberId = randomHex(16);
  const card = memberCard(p.identity, memberId);
  const result = await mintFeed(p.relay, p.keys.feedId, p.keys.authKeyHex, card, p.signal);
  const created = result.created_at || Math.floor(Date.now() / 1000);
  return newFeed(p.name, p.relay.url, p.keys, memberId, created, [
    { ...card, joined_at: created },
  ]);
}

export interface JoinFeedParams {
  identity: Identity;
  relayUrl: string;
  /** Derived from the channel password against `relayUrl`. */
  keys: DerivedChannel;
  name: string;
  hooks: PinHooks;
  signal?: AbortSignal;
}

/** Join the channel these keys name: probe, publish a member card, fetch the
 * roster. A wrong password and a channel that does not exist both reject at
 * the probe with the same 401, before anything is published. */
export async function joinFeed(p: JoinFeedParams): Promise<Feed> {
  const authKey = hexToBytes(p.keys.authKeyHex);
  const feedId = p.keys.feedId;
  const client = new FeedClient(new URL(p.relayUrl).origin);
  await client.getMeta(feedId, authKey, p.signal);
  const memberId = randomHex(16);
  await client.putMember(feedId, authKey, memberId, memberCard(p.identity, memberId), p.signal);
  const roster = await client.listMembers(feedId, authKey, { signal: p.signal });

  const feed = newFeed(
    p.name, p.relayUrl, p.keys, memberId, Math.floor(Date.now() / 1000), roster,
  );
  // Record the devices already present. The roster is in hand, so no refetch.
  const ctx = feedContext(feed, p.identity);
  const known = new Set<string>();
  for (const m of roster) pinMember(m, ctx, p.hooks, known);
  return feed;
}

/** Leave a feed: best-effort member-card deletion on the relay. */
export async function leaveFeed(feed: Feed, identity: Identity, signal?: AbortSignal): Promise<void> {
  const ctx = feedContext(feed, identity);
  await ctx.client.deleteMember(feed.feed_id, ctx.authKey, feed.member_id, signal);
}
