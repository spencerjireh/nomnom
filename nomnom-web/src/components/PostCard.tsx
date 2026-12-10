import { memo, useState } from "react";
import { deletePost, editPost, pinPost } from "../state/actions";
import { postTags } from "../crypto/feeds";
import { timeLabel } from "../feedView";
import { AttachmentView } from "./AttachmentView";
import { MarkdownBody } from "./Viewer";
import type { FeedPost } from "../types";

// Past this, a post starts folded so one long paste does not bury the feed.
const FOLD_CHARS = 1500;
const FOLD_LINES = 24;

function isLong(text: string): boolean {
  return text.length > FOLD_CHARS || text.split("\n").length > FOLD_LINES;
}

/** One post: who and when, its text as markdown, its files, its tags, and what
 * can be done to it. Any device on the channel can edit, pin or delete any
 * post; the name shown is the device that wrote the current version. */
export const PostCard = memo(function PostCard({
  post,
  mine,
  now,
  onTag,
}: {
  post: FeedPost;
  mine: boolean;
  /** A coarse clock passed down so every card's "5 min ago" ticks together. */
  now: number;
  onTag: (tag: string) => void;
}) {
  const [mode, setMode] = useState<"view" | "edit" | "confirm-delete">("view");
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [unfolded, setUnfolded] = useState(false);

  const tags = postTags(post.text);
  const folded = isLong(post.text) && !unfolded;

  async function run(action: () => Promise<void>, then?: () => void) {
    setBusy(true);
    setError(null);
    try {
      await action();
      then?.();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(post.text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      setError("could not copy");
    }
  }

  const posted = new Date(post.pa * 1000);
  const draftBody = draft.trim();
  const canSave = !busy && draftBody !== post.text && (draftBody !== "" || post.att.length > 0);

  return (
    <article className={post.pinned ? "post pinned" : "post"} aria-label={`post by ${mine ? "you" : post.senderName}`}>
      <header className="post-head">
        <span className="post-author">{mine ? "you" : post.senderName}</span>
        <time className="dim small" dateTime={posted.toISOString()} title={posted.toLocaleString()}>
          {timeLabel(post.pa * 1000, now)}
        </time>
        {post.ea > 0 && (
          <span className="dim small" title={`edited ${new Date(post.ea * 1000).toLocaleString()}`}>
            · edited
          </span>
        )}
        {post.pinned && <span className="post-pin small">pinned</span>}
      </header>

      {mode === "edit" ? (
        <div className="post-edit">
          <textarea
            className="textbox"
            aria-label="edit post"
            value={draft}
            rows={Math.min(16, Math.max(3, draft.split("\n").length + 1))}
            disabled={busy}
            autoFocus
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") setMode("view");
              if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && canSave) {
                e.preventDefault();
                void run(() => editPost(post.sid, draftBody), () => setMode("view"));
              }
            }}
          />
          <div className="post-actions">
            <button type="button" className="chip" disabled={busy} onClick={() => setMode("view")}>
              cancel
            </button>
            <button
              type="button"
              className="chip active"
              disabled={!canSave}
              onClick={() => run(() => editPost(post.sid, draftBody), () => setMode("view"))}
            >
              {busy ? "saving…" : "save"}
            </button>
          </div>
        </div>
      ) : (
        post.text !== "" && (
          <div className={folded ? "post-text folded" : "post-text"}>
            <MarkdownBody text={post.text} />
          </div>
        )
      )}
      {mode !== "edit" && isLong(post.text) && (
        <button type="button" className="linklike small post-fold" onClick={() => setUnfolded((u) => !u)}>
          {folded ? "show all" : "show less"}
        </button>
      )}

      {post.att.length > 0 && (
        <div className="post-files">
          {post.att.map((a) => (
            <AttachmentView key={a.bid} post={post} att={a} />
          ))}
        </div>
      )}

      {tags.length > 0 && mode !== "edit" && (
        <div className="post-tags">
          {tags.map((t) => (
            <button key={t} type="button" className="tag" onClick={() => onTag(t)}>
              #{t}
            </button>
          ))}
        </div>
      )}

      {error && (
        <p className="err small post-error" role="alert">
          {error}
        </p>
      )}

      {mode === "view" && (
        <div className="post-actions">
          {post.text !== "" && (
            <button type="button" className="chip" onClick={copy}>
              {copied ? "copied ✓" : "copy"}
            </button>
          )}
          <button
            type="button"
            className="chip"
            disabled={busy}
            onClick={() => {
              setDraft(post.text);
              setError(null);
              setMode("edit");
            }}
          >
            edit
          </button>
          <button
            type="button"
            className="chip"
            disabled={busy}
            onClick={() => run(() => pinPost(post.sid, !post.pinned))}
          >
            {post.pinned ? "unpin" : "pin"}
          </button>
          <button type="button" className="chip danger" disabled={busy} onClick={() => setMode("confirm-delete")}>
            delete
          </button>
        </div>
      )}
      {mode === "confirm-delete" && (
        <div className="post-actions">
          <span className="err small">delete from every device?</span>
          <button type="button" className="chip" disabled={busy} onClick={() => setMode("view")}>
            keep
          </button>
          <button
            type="button"
            className="chip danger"
            disabled={busy}
            onClick={() => run(() => deletePost(post.sid), undefined).then(() => setMode("view"))}
          >
            {busy ? "deleting…" : "delete"}
          </button>
        </div>
      )}
    </article>
  );
});
