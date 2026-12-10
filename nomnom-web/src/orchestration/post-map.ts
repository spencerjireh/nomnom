// Maps a post onto the timeline's rows. A post is markdown text plus any
// number of attached files; the timeline shows one row per piece: the text as
// `message.txt` (its bytes are in the post, so the row carries them), and one
// row per attachment (bytes fetched on demand).

import type { Post } from "../crypto/feeds";
import type { Member, TimelineEntry } from "../types";

export const TEXT_ROW_NAME = "message.txt";

const enc = new TextEncoder();

/** The sender's roster entry, or `null` if the post must be dropped: its
 * signing key is not the one the roster has for that device (a spoof). */
export function resolveSender(post: Post, roster: Member[]): { name: string } | null {
  const found = roster.find((m) => m.member_id === post.smid);
  if (!found) return { name: "(unknown)" };
  if (found.identity_pubkey && found.identity_pubkey !== post.sik) return null;
  return { name: found.name || "(unknown)" };
}

/** The rows for one post. Row ids are stable (`<slot>` for the text,
 * `<slot>/<blob>` for a file), so re-mapping an edited post replaces in place. */
export function postToEntries(
  post: Post,
  opts: { mine: boolean; peerName: string; fallbackAt: number },
): TimelineEntry[] {
  const at = (post.pa || opts.fallbackAt) * 1000;
  const base = opts.mine
    ? ({ kind: "send", status: "served" } as const)
    : ({ kind: "receive", status: "held", peerName: opts.peerName } as const);
  const rows: TimelineEntry[] = [];
  if (post.text !== "" || post.att.length === 0) {
    const bytes = enc.encode(post.text);
    rows.push({
      ...base,
      id: post.sid,
      name: TEXT_ROW_NAME,
      bytes: bytes.length,
      at,
      body: bytes.buffer as ArrayBuffer,
      slot_id: post.sid,
    });
  }
  for (const a of post.att) {
    rows.push({
      ...base,
      id: `${post.sid}/${a.bid}`,
      name: a.fn,
      bytes: a.fs,
      at,
      slot_id: post.sid,
      att: a,
    });
  }
  return rows;
}
