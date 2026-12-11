import { useEffect, useMemo, useState } from "react";
import { useStore } from "../state/store";
import { dismissPending } from "../state/actions";
import { groupByDay, matchesQuery, sortPosts } from "../feedView";
import { useMinute } from "../hooks";
import { fmtSize } from "../util/format";
import { PostCard } from "./PostCard";
import type { PendingPost } from "../types";

// How many posts are rendered before "Show older". A search always looks at
// every post, not just the ones on screen.
const PAGE = 60;

/** A post on its way to the relay: a progress bar, or why it did not go. */
function PendingCard({ post }: { post: PendingPost }) {
  const pct = Math.round(post.progress * 100);
  return (
    <article className={post.error ? "post failed" : "post"} aria-label="Post being published">
      <header className="post-head">
        <span className="post-author">You</span>
        <span>{post.error ? "Not posted" : "Posting…"}</span>
      </header>
      {post.text !== "" && <div className="post-text plain">{post.text}</div>}
      {post.files.map((f, i) => (
        <div key={`${f.name}-${i}`} className="file-row">
          <span className="file-name">{f.name}</span>
          <span className="small muted">{fmtSize(f.size)}</span>
        </div>
      ))}
      {post.error ? (
        <div className="post-row">
          <span className="small error" role="alert">
            {post.error} Your draft is still in the box above.
          </span>
          <span className="spacer" />
          <button type="button" className="btn compact" onClick={() => dismissPending(post.id)}>
            Dismiss
          </button>
        </div>
      ) : (
        <div className="meter" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
          <div style={{ width: `${pct}%` }} />
        </div>
      )}
    </article>
  );
}

/** The channel's posts: those on their way out, then pinned ones, then the
 * rest newest first under a heading per day. `query` narrows all of it. */
export function Feed({ query, onClearQuery }: { query: string; onClearQuery: () => void }) {
  const postsById = useStore((s) => s.posts);
  const pending = useStore((s) => s.pending);
  const loaded = useStore((s) => s.postsLoaded);
  const memberId = useStore((s) => s.channel?.member_id);
  const [shown, setShown] = useState(PAGE);
  const now = useMinute();

  const all = useMemo(() => sortPosts(Object.values(postsById)), [postsById]);
  const filtering = query.trim() !== "";
  const matching = useMemo(
    () => (filtering ? all.filter((p) => matchesQuery(p, query)) : all),
    [all, filtering, query],
  );
  const pinned = useMemo(() => matching.filter((p) => p.pinned), [matching]);
  const rest = useMemo(() => matching.filter((p) => !p.pinned), [matching]);
  const groups = useMemo(() => groupByDay(rest.slice(0, shown), now), [rest, shown, now]);

  // A new search starts from the top again.
  useEffect(() => setShown(PAGE), [query]);

  return (
    <div className="feed">
      {filtering && (
        <p className="small muted">
          {matching.length} of {all.length} post{all.length === 1 ? "" : "s"}{" "}
          <button type="button" className="link" onClick={onClearQuery}>
            Clear search
          </button>
        </p>
      )}

      {pending.length > 0 && (
        <section className="feed-section" aria-label="Posts being published">
          {pending.map((p) => (
            <PendingCard key={p.id} post={p} />
          ))}
        </section>
      )}

      {all.length === 0 && pending.length === 0 && (
        <div className="feed-empty">
          {loaded ? (
            <>
              <p>Nothing here yet.</p>
              <p className="small">Write a note or attach a file above. It shows up on every device.</p>
            </>
          ) : (
            <p>Loading…</p>
          )}
        </div>
      )}
      {all.length > 0 && matching.length === 0 && (
        <div className="feed-empty">
          <p>No posts match.</p>
        </div>
      )}

      {pinned.length > 0 && (
        <section className="feed-section" aria-label="Pinned posts">
          <h2 className="feed-day">Pinned</h2>
          {pinned.map((p) => (
            <PostCard key={p.sid} post={p} mine={p.smid === memberId} now={now} />
          ))}
        </section>
      )}

      {groups.map((g) => (
        <section key={g.label} className="feed-section" aria-label={`Posts from ${g.label}`}>
          <h2 className="feed-day">{g.label}</h2>
          {g.posts.map((p) => (
            <PostCard key={p.sid} post={p} mine={p.smid === memberId} now={now} />
          ))}
        </section>
      ))}

      {rest.length > shown && (
        <button type="button" className="btn" onClick={() => setShown((n) => n + PAGE)}>
          Show older ({rest.length - shown} more)
        </button>
      )}
    </div>
  );
}
