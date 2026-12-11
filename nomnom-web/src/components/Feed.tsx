import { useEffect, useMemo, useState } from "react";
import { useStore } from "../state/store";
import { discardPending, retryPending } from "../state/actions";
import { groupByDay, matchesQuery, sortPosts } from "../feedView";
import { useMinute } from "../hooks";
import { fmtSize } from "../util/format";
import { PostCard } from "./PostCard";
import type { PendingPost } from "../types";

// How many posts are rendered before "Show older". A search always looks at
// every post, not just the ones on screen.
const PAGE = 60;

const PENDING_LABEL: Record<PendingPost["state"], string> = {
  queued: "Queued",
  sending: "Posting…",
  waiting: "Waiting to send",
  failed: "Not posted",
};

/** A post the relay does not have yet: going out (with a progress bar),
 * waiting for a connection, or refused. It can be sent again or thrown away. */
function PendingCard({ post }: { post: PendingPost }) {
  const pct = Math.round(post.progress * 100);
  return (
    <article className={post.state === "failed" ? "post failed" : "post pending"} aria-label="Post not sent yet">
      <header className="post-head">
        <span className="post-author">You</span>
        <span>{PENDING_LABEL[post.state]}</span>
      </header>
      {post.text !== "" && <div className="post-text plain">{post.text}</div>}
      {post.files.map((f, i) => (
        <div key={`${f.name}-${i}`} className="file-row">
          <span className="file-name">{f.name}</span>
          <span className="small muted">{fmtSize(f.size)}</span>
        </div>
      ))}
      {post.state === "sending" && (
        <div className="meter" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
          <div style={{ width: `${pct}%` }} />
        </div>
      )}
      <div className="post-row">
        {post.state === "failed" && (
          <span className="small error" role="alert">
            {post.error}
          </span>
        )}
        {post.state === "waiting" && (
          <span className="small muted">{post.error} It is saved here and will be sent by itself.</span>
        )}
        <span className="spacer" />
        <span className="post-actions">
          {(post.state === "waiting" || post.state === "failed") && (
            <button type="button" className="btn compact" onClick={() => retryPending(post.id)}>
              {post.state === "failed" ? "Try again" : "Send now"}
            </button>
          )}
          <button type="button" className="btn compact" onClick={() => discardPending(post.id)}>
            {post.state === "sending" ? "Cancel" : "Discard"}
          </button>
        </span>
      </div>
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
        <section className="feed-section" aria-label="Posts not sent yet">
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
