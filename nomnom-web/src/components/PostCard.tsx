import { memo, useState } from "react";
import { deletePost, editPost, pinPost } from "../state/actions";
import { timeLabel } from "../feedView";
import { friendlyRelayMessage } from "../relay/errors";
import { AttachmentView } from "./AttachmentView";
import { Menu } from "./Menu";
import { MarkdownBody } from "./Viewer";
import type { FeedPost } from "../types";

// Past this, a post starts folded so one long paste does not bury the feed.
const FOLD_CHARS = 1500;
const FOLD_LINES = 24;

function isLong(text: string): boolean {
  return text.length > FOLD_CHARS || text.split("\n").length > FOLD_LINES;
}

/** One post: who and when, its text as markdown, its files, and a menu of
 * what can be done to it. Any device on the channel can edit, pin or delete
 * any post; the name shown is the device that wrote the current version. */
export const PostCard = memo(function PostCard({
  post,
  mine,
  now,
}: {
  post: FeedPost;
  mine: boolean;
  /** A coarse clock passed down so every card's "5 min ago" ticks together. */
  now: number;
}) {
  const [mode, setMode] = useState<"view" | "edit" | "confirm-delete">("view");
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [unfolded, setUnfolded] = useState(false);

  const author = mine ? "You" : post.senderName;
  const long = isLong(post.text);
  const folded = long && !unfolded;

  async function run(action: () => Promise<void>, then?: () => void) {
    setBusy(true);
    setError(null);
    try {
      await action();
      then?.();
    } catch (e) {
      setError(friendlyRelayMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(post.text);
      setNote("Copied");
      window.setTimeout(() => setNote(null), 1600);
    } catch {
      setError("Could not copy.");
    }
  }

  const posted = new Date(post.pa * 1000);
  const draftBody = draft.trim();
  const canSave = !busy && draftBody !== post.text && (draftBody !== "" || post.att.length > 0);
  const save = () => run(() => editPost(post.sid, draftBody), () => setMode("view"));

  return (
    <article className={post.pinned ? "post pinned" : "post"} aria-label={`Post by ${author}`}>
      <header className="post-head">
        <span className="post-author">{author}</span>
        <time dateTime={posted.toISOString()} title={posted.toLocaleString()}>
          {timeLabel(post.pa * 1000, now)}
        </time>
        {post.ea > 0 && (
          <span title={`Edited ${new Date(post.ea * 1000).toLocaleString()}`}>edited</span>
        )}
        {post.pinned && <span className="badge">Pinned</span>}
        {note && <span role="status">{note}</span>}
      </header>

      {mode === "view" && (
        <Menu
          label={`Actions for post by ${author}`}
          disabled={busy}
          items={[
            ...(post.text !== "" ? [{ label: "Copy text", onSelect: copy }] : []),
            {
              label: "Edit",
              onSelect: () => {
                setDraft(post.text);
                setError(null);
                setMode("edit");
              },
            },
            { label: post.pinned ? "Unpin" : "Pin", onSelect: () => run(() => pinPost(post.sid, !post.pinned)) },
            { label: "Delete", danger: true, onSelect: () => setMode("confirm-delete") },
          ]}
        />
      )}

      {mode === "edit" ? (
        <>
          <textarea
            className="textarea"
            aria-label="Edit post"
            value={draft}
            rows={Math.min(16, Math.max(3, draft.split("\n").length + 1))}
            disabled={busy}
            autoFocus
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") setMode("view");
              if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && canSave) {
                e.preventDefault();
                void save();
              }
            }}
          />
          <div className="post-row">
            <span className="spacer" />
            <button type="button" className="btn compact" disabled={busy} onClick={() => setMode("view")}>
              Cancel
            </button>
            <button type="button" className="btn compact primary" disabled={!canSave} onClick={save}>
              {busy ? "Saving…" : "Save"}
            </button>
          </div>
        </>
      ) : (
        post.text !== "" && (
          <div className={folded ? "post-text folded" : "post-text"}>
            <MarkdownBody text={post.text} />
          </div>
        )
      )}
      {mode !== "edit" && long && (
        <div>
          <button type="button" className="link small" aria-expanded={!folded} onClick={() => setUnfolded((u) => !u)}>
            {folded ? "Show more" : "Show less"}
          </button>
        </div>
      )}

      {post.att.length > 0 && (
        <div className="post-files">
          {post.att.map((a) => (
            <AttachmentView key={a.bid} post={post} att={a} />
          ))}
        </div>
      )}

      {error && (
        <p className="small error" role="alert">
          {error}
        </p>
      )}

      {mode === "confirm-delete" && (
        <div className="post-row">
          <span className="small error">Delete from every device?</span>
          <span className="spacer" />
          <button type="button" className="btn compact" disabled={busy} onClick={() => setMode("view")}>
            Keep
          </button>
          <button
            type="button"
            className="btn compact danger"
            disabled={busy}
            onClick={() => run(() => deletePost(post.sid)).then(() => setMode("view"))}
          >
            {busy ? "Deleting…" : "Delete"}
          </button>
        </div>
      )}
    </article>
  );
});
