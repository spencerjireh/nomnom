// The feed's pure rules: order, search, tags, day grouping, time labels, and
// which attachments may be shown inline.

import { describe, expect, it } from "vitest";
import {
  dayLabel,
  groupByDay,
  inlineImageType,
  looksViewable,
  matchesFilter,
  sortPosts,
  tagCounts,
  timeLabel,
  INLINE_IMAGE_MAX_BYTES,
} from "../src/feedView";
import type { FeedPost } from "../src/types";

function post(sid: string, over: Partial<FeedPost> = {}): FeedPost {
  return {
    sid, rev: 1, seq: 1, smid: "m", sik: "ab".repeat(32), senderName: "macmini",
    pa: 1000, ea: 0, text: "", att: [], pinned: false, ...over,
  };
}
const att = (fn: string, fs = 10, mime = "") => ({ bid: "b", fn, fs, ch: "aa".repeat(32), mime });

describe("sortPosts", () => {
  it("is newest first by when the post was written, not by seq, and stable on ties", () => {
    const sorted = sortPosts([
      post("b", { pa: 5, seq: 99 }), // edited last, but old
      post("a", { pa: 9, seq: 1 }),
      post("d", { pa: 7 }),
      post("c", { pa: 7 }),
    ]);
    expect(sorted.map((p) => p.sid)).toEqual(["a", "d", "c", "b"]);
  });
});

describe("matchesFilter", () => {
  const p = post("s", {
    text: "Dentist on Tuesday #health/teeth and #Todo",
    att: [att("Invoice-March.pdf")],
  });

  it("matches everything with no filter", () => {
    expect(matchesFilter(p, { query: "", tag: "" })).toBe(true);
    expect(matchesFilter(p, { query: "   ", tag: "" })).toBe(true);
  });

  it("needs every word, in any order, ignoring case; file and author names count", () => {
    expect(matchesFilter(p, { query: "tuesday DENTIST", tag: "" })).toBe(true);
    expect(matchesFilter(p, { query: "dentist friday", tag: "" })).toBe(false);
    expect(matchesFilter(p, { query: "invoice", tag: "" })).toBe(true);
    expect(matchesFilter(p, { query: "macmini", tag: "" })).toBe(true);
  });

  it("a tag matches itself and anything nested under it, not a longer name", () => {
    expect(matchesFilter(p, { query: "", tag: "todo" })).toBe(true);
    expect(matchesFilter(p, { query: "", tag: "health" })).toBe(true);
    expect(matchesFilter(p, { query: "", tag: "health/teeth" })).toBe(true);
    expect(matchesFilter(p, { query: "", tag: "heal" })).toBe(false);
    expect(matchesFilter(p, { query: "", tag: "work" })).toBe(false);
  });

  it("tag and text narrow together", () => {
    expect(matchesFilter(p, { query: "dentist", tag: "todo" })).toBe(true);
    expect(matchesFilter(p, { query: "plumber", tag: "todo" })).toBe(false);
  });
});

describe("tagCounts", () => {
  it("counts posts per tag, most used first, then by name", () => {
    const counts = tagCounts([
      post("1", { text: "#b #a" }),
      post("2", { text: "#a again #a" }), // one post counts once
      post("3", { text: "#c #A" }),
      post("4", { text: "no tags" }),
    ]);
    expect(counts).toEqual([
      { tag: "a", count: 3 },
      { tag: "b", count: 1 },
      { tag: "c", count: 1 },
    ]);
  });
});

describe("day and time labels", () => {
  const noon = new Date(2026, 11, 10, 12, 0, 0).getTime(); // 10 Dec 2026, local

  it("names today and yesterday by calendar day, not by 24 hours", () => {
    expect(dayLabel(new Date(2026, 11, 10, 0, 1).getTime(), noon)).toBe("today");
    expect(dayLabel(new Date(2026, 11, 9, 23, 59).getTime(), noon)).toBe("yesterday");
    expect(dayLabel(new Date(2026, 11, 8, 12, 0).getTime(), noon)).not.toMatch(/today|yesterday/);
  });

  it("shows the year only for other years", () => {
    expect(dayLabel(new Date(2026, 2, 3).getTime(), noon)).not.toContain("2026");
    expect(dayLabel(new Date(2025, 2, 3).getTime(), noon)).toContain("2025");
  });

  it("groups consecutive posts that share a day", () => {
    const s = (y: number, m: number, d: number, h: number) => Math.floor(new Date(y, m, d, h).getTime() / 1000);
    const groups = groupByDay(
      [
        post("a", { pa: s(2026, 11, 10, 11) }),
        post("b", { pa: s(2026, 11, 10, 1) }),
        post("c", { pa: s(2026, 11, 9, 22) }),
        post("d", { pa: s(2026, 10, 1, 9) }),
      ],
      noon,
    );
    expect(groups.map((g) => [g.label, g.posts.map((p) => p.sid)])).toEqual([
      ["today", ["a", "b"]],
      ["yesterday", ["c"]],
      [groups[2].label, ["d"]],
    ]);
  });

  it("uses relative times for the recent past and the clock after that", () => {
    expect(timeLabel(noon - 5_000, noon)).toBe("just now");
    expect(timeLabel(noon + 90_000, noon)).toBe("just now"); // sender's clock ahead
    expect(timeLabel(noon - 5 * 60_000, noon)).toBe("5 min ago");
    expect(timeLabel(noon - 3 * 3_600_000, noon)).toBe("3 h ago");
    expect(timeLabel(new Date(2026, 11, 10, 4, 7).getTime(), noon)).toBe("04:07");
  });
});

describe("attachments", () => {
  it("shows only small raster images inline, typed by extension from a fixed list", () => {
    expect(inlineImageType(att("a.PNG"))).toBe("image/png");
    expect(inlineImageType(att("a.jpeg"))).toBe("image/jpeg");
    expect(inlineImageType(att("a.webp"))).toBe("image/webp");
    expect(inlineImageType(att("big.png", INLINE_IMAGE_MAX_BYTES + 1))).toBeNull();
    // Never SVG, and never on the sender's say-so.
    expect(inlineImageType(att("a.svg", 10, "image/svg+xml"))).toBeNull();
    expect(inlineImageType(att("a.html", 10, "image/png"))).toBeNull();
    expect(inlineImageType(att("png"))).toBeNull();
  });

  it("offers a text view for text-like files of a sane size", () => {
    expect(looksViewable(att("notes.md"))).toBe(true);
    expect(looksViewable(att("data", 10, "text/plain"))).toBe(true);
    expect(looksViewable(att("photo.png"))).toBe(false);
    expect(looksViewable(att("huge.log", 3 * 1024 * 1024))).toBe(false);
  });
});
