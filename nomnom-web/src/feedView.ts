// Pure helpers behind the feed view: ordering, search, tags, day grouping and
// time labels. No React, no store, so the rules are testable on their own.

import { postTags } from "./crypto/feeds";
import type { Attachment } from "./crypto/feeds";
import type { FeedPost } from "./types";

/** Newest first, by when a post was written (an edit or a pin does not move
 * it). The post id breaks ties so the order is stable. */
export function sortPosts(posts: Iterable<FeedPost>): FeedPost[] {
  return [...posts].sort((a, b) => b.pa - a.pa || (a.sid < b.sid ? 1 : a.sid > b.sid ? -1 : 0));
}

export interface PostFilter {
  /** Free text: every word must appear in the post's text, a file name or the
   * author's name (case-insensitive). */
  query: string;
  /** A tag (without `#`), or "" for none. Matches the tag and anything nested
   * under it: `work` matches `#work` and `#work/urgent`. */
  tag: string;
}

export function matchesFilter(post: FeedPost, f: PostFilter): boolean {
  if (f.tag) {
    const tag = f.tag.toLowerCase();
    if (!postTags(post.text).some((t) => t === tag || t.startsWith(`${tag}/`))) return false;
  }
  const words = f.query.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return true;
  const hay = [post.text, post.senderName, ...post.att.map((a) => a.fn)].join("\n").toLowerCase();
  return words.every((w) => hay.includes(w));
}

/** Every tag in use with how many posts carry it, most used first. */
export function tagCounts(posts: Iterable<FeedPost>): { tag: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const p of posts) for (const t of postTags(p.text)) counts.set(t, (counts.get(t) ?? 0) + 1);
  return [...counts]
    .map(([tag, count]) => ({ tag, count }))
    .sort((a, b) => b.count - a.count || (a.tag < b.tag ? -1 : 1));
}

function startOfDay(ms: number): number {
  const d = new Date(ms);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

/** "today", "yesterday", else a date (with the year only when it is not this
 * year). Local time. */
export function dayLabel(ms: number, now: number = Date.now()): string {
  const days = Math.round((startOfDay(now) - startOfDay(ms)) / 86_400_000);
  if (days === 0) return "today";
  if (days === 1) return "yesterday";
  const d = new Date(ms);
  const sameYear = d.getFullYear() === new Date(now).getFullYear();
  return d.toLocaleDateString(undefined, {
    weekday: "short",
    month: "short",
    day: "numeric",
    ...(sameYear ? {} : { year: "numeric" }),
  });
}

/** Split posts (already sorted) into runs that share a calendar day. */
export function groupByDay(
  posts: FeedPost[],
  now: number = Date.now(),
): { label: string; posts: FeedPost[] }[] {
  const groups: { label: string; posts: FeedPost[] }[] = [];
  for (const p of posts) {
    const label = dayLabel(p.pa * 1000, now);
    const last = groups[groups.length - 1];
    if (last && last.label === label) last.posts.push(p);
    else groups.push({ label, posts: [p] });
  }
  return groups;
}

/** "just now", "5 min ago", "3 h ago", else the clock time (the day comes
 * from the group header). */
export function timeLabel(ms: number, now: number = Date.now()): string {
  const age = now - ms;
  if (age < 60_000) return "just now"; // also covers a sender's clock running ahead
  if (age < 3_600_000) return `${Math.floor(age / 60_000)} min ago`;
  if (age < 6 * 3_600_000) return `${Math.floor(age / 3_600_000)} h ago`;
  const d = new Date(ms);
  return `${d.getHours().toString().padStart(2, "0")}:${d.getMinutes().toString().padStart(2, "0")}`;
}

/** Images small enough, and of a kind safe enough, to show in the feed
 * without being asked. SVG is deliberately absent: it is a document, not a
 * picture. */
const INLINE_IMAGE_TYPES: Record<string, string> = {
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
};
export const INLINE_IMAGE_MAX_BYTES = 1024 * 1024;

/** The media type to show this attachment as an inline image under, or null.
 * Decided from the file name's extension, never from the sender's claimed
 * type, and always one of a fixed list. */
export function inlineImageType(att: Attachment): string | null {
  if (att.fs > INLINE_IMAGE_MAX_BYTES) return null;
  const ext = att.fn.includes(".") ? att.fn.slice(att.fn.lastIndexOf(".") + 1).toLowerCase() : "";
  return INLINE_IMAGE_TYPES[ext] ?? null;
}

const TEXT_EXT = /\.(txt|md|markdown|log|json|csv|tsv|ya?ml|toml|ini|conf|xml|html?|css|js|mjs|ts|tsx|jsx|py|rb|go|rs|java|c|h|cpp|sh|zsh|sql|diff|patch)$/i;
export const TEXT_VIEW_MAX_BYTES = 2 * 1024 * 1024;

/** Worth offering "view" for: plausibly text, and small enough to open. */
export function looksViewable(att: Attachment): boolean {
  if (att.fs > TEXT_VIEW_MAX_BYTES) return false;
  return att.mime.startsWith("text/") || TEXT_EXT.test(att.fn);
}
