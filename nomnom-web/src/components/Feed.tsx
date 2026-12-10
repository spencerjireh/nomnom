import { useCallback, useEffect, useMemo, useState } from "react";
import { useStore } from "../state/store";
import { dismissPending } from "../state/actions";
import { groupByDay, matchesFilter, sortPosts, tagCounts } from "../feedView";
import { fmtSize } from "../util/format";
import { PostCard } from "./PostCard";
import type { PendingPost } from "../types";

// How many posts are rendered before "show older". Search and tag filters
// always look at every post, not just the ones on screen.
const PAGE = 60;
const TAGS_SHOWN = 14;

/** A clock that ticks once a minute, for the relative times. */
function useMinute(): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 60_000);
    return () => window.clearInterval(t);
  }, []);
  return now;
}

function PendingRow({ post }: { post: PendingPost }) {
  const pct = Math.round(post.progress * 100);
  return (
    <article className={post.error ? "post pending failed" : "post pending"} aria-label="post being published">
      <header className="post-head">
        <span className="post-author">you</span>
        <span className="dim small">{post.error ? "not posted" : "posting…"}</span>
      </header>
      {post.text !== "" && <div className="post-text pending-text">{post.text}</div>}
      {post.files.map((f, i) => (
        <div key={`${f.name}-${i}`} className="attachment-row">
          <span className="row-name attachment-name">{f.name}</span>
          <span className="dim small">· {fmtSize(f.size)}</span>
        </div>
      ))}
      {post.error ? (
        <div className="post-actions">
          <span className="err small" role="alert">
            {post.error}. your draft is still in the box above.
          </span>
          <button type="button" className="chip" onClick={() => dismissPending(post.id)}>
            dismiss
          </button>
        </div>
      ) : (
        <div className="row-progress" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
          <div className="row-progress-fill" style={{ width: `${pct}%` }} />
        </div>
      )}
    </article>
  );
}

/** The channel's feed: a search box and tag filter, posts being published,
 * pinned posts, then everything else newest first, grouped by day. */
export function Feed() {
  const postsById = useStore((s) => s.posts);
  const pending = useStore((s) => s.pending);
  const loaded = useStore((s) => s.postsLoaded);
  const memberId = useStore((s) => s.channel?.member_id);
  const [query, setQuery] = useState("");
  const [tag, setTag] = useState("");
  const [shown, setShown] = useState(PAGE);
  const now = useMinute();

  const all = useMemo(() => sortPosts(Object.values(postsById)), [postsById]);
  const tags = useMemo(() => tagCounts(all), [all]);
  const filtering = query.trim() !== "" || tag !== "";
  const matching = useMemo(
    () => (filtering ? all.filter((p) => matchesFilter(p, { query, tag })) : all),
    [all, filtering, query, tag],
  );
  const pinned = useMemo(() => matching.filter((p) => p.pinned), [matching]);
  const rest = useMemo(() => matching.filter((p) => !p.pinned), [matching]);
  const groups = useMemo(() => groupByDay(rest.slice(0, shown), now), [rest, shown, now]);

  // A new filter starts from the top again.
  useEffect(() => setShown(PAGE), [query, tag]);

  // Stable, so memoised cards do not re-render when the search box changes.
  const pickTag = useCallback((t: string) => setTag((cur) => (cur === t ? "" : t)), []);

  return (
    <div className="feed">
      {all.length > 0 && (
        <div className="feed-tools">
          <input
            type="search"
            className="feed-search"
            aria-label="search posts"
            placeholder="search posts and file names"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {tags.length > 0 && (
            <div className="feed-tags" aria-label="tags">
              {tags.slice(0, TAGS_SHOWN).map(({ tag: t, count }) => (
                <button
                  key={t}
                  type="button"
                  className={t === tag ? "tag active" : "tag"}
                  aria-pressed={t === tag}
                  onClick={() => pickTag(t)}
                >
                  #{t} <span className="dim">{count}</span>
                </button>
              ))}
              {tag !== "" && !tags.slice(0, TAGS_SHOWN).some((t) => t.tag === tag) && (
                <button type="button" className="tag active" aria-pressed onClick={() => setTag("")}>
                  #{tag} ✕
                </button>
              )}
            </div>
          )}
          {filtering && (
            <p className="dim small feed-count">
              {matching.length} of {all.length} post{all.length === 1 ? "" : "s"}{" "}
              <button
                type="button"
                className="linklike"
                onClick={() => {
                  setQuery("");
                  setTag("");
                }}
              >
                clear
              </button>
            </p>
          )}
        </div>
      )}

      {pending.map((p) => (
        <PendingRow key={p.id} post={p} />
      ))}

      {all.length === 0 && pending.length === 0 && (
        <div className="feed-empty dim">
          {loaded ? (
            <>
              <p>nothing here yet.</p>
              <p className="small">write a note or attach a file above. it shows up on every device.</p>
            </>
          ) : (
            <p>loading…</p>
          )}
        </div>
      )}
      {all.length > 0 && matching.length === 0 && (
        <div className="feed-empty dim">
          <p>no posts match.</p>
        </div>
      )}

      {pinned.length > 0 && (
        <section className="feed-section" aria-label="pinned posts">
          <h3 className="feed-day">pinned</h3>
          {pinned.map((p) => (
            <PostCard key={p.sid} post={p} mine={p.smid === memberId} now={now} onTag={pickTag} />
          ))}
        </section>
      )}

      {groups.map((g) => (
        <section key={g.label} className="feed-section" aria-label={`posts from ${g.label}`}>
          <h3 className="feed-day">{g.label}</h3>
          {g.posts.map((p) => (
            <PostCard key={p.sid} post={p} mine={p.smid === memberId} now={now} onTag={pickTag} />
          ))}
        </section>
      ))}

      {rest.length > shown && (
        <button type="button" className="btn ghost feed-more" onClick={() => setShown((n) => n + PAGE)}>
          show older ({rest.length - shown} more)
        </button>
      )}
    </div>
  );
}
