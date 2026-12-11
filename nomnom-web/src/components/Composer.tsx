import { useEffect, useRef, useState } from "react";
import { MAX_PAYLOAD_BYTES } from "../config";
import { POST_MAX_ATTACHMENTS } from "../crypto/constants";
import { createPost } from "../state/actions";
import { persistence } from "../state/persistence";
import { fmtSize } from "../util/format";
import { Icon } from "./Icon";

/** Where posts are written: markdown text, files, or both, sent as one post.
 * Files can be dropped anywhere on it or pasted into the text. Ctrl/Cmd+Enter
 * posts. Posting hands the post to the outbox and clears the box at once, so
 * the next note can be written while the last one is still going out (or
 * waiting for a connection). The text survives a reload until it is posted. */
export function Composer() {
  const [text, setText] = useState(persistence.loadDraft);
  const [files, setFiles] = useState<File[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  function addFiles(incoming: File[]) {
    if (incoming.length === 0) return;
    const tooBig = incoming.filter((f) => f.size > MAX_PAYLOAD_BYTES);
    let next = [...files, ...incoming.filter((f) => f.size <= MAX_PAYLOAD_BYTES)];
    const problems: string[] = [];
    if (tooBig.length) {
      problems.push(
        `Too big (the limit is ${fmtSize(MAX_PAYLOAD_BYTES)}): ${tooBig.map((f) => f.name).join(", ")}`,
      );
    }
    if (next.length > POST_MAX_ATTACHMENTS) {
      problems.push(`A post holds at most ${POST_MAX_ATTACHMENTS} files; the rest were left out`);
      next = next.slice(0, POST_MAX_ATTACHMENTS);
    }
    setError(problems.length ? problems.join(". ") + "." : null);
    setFiles(next);
  }

  // Keep the draft on disk a moment after typing stops.
  useEffect(() => {
    const t = window.setTimeout(() => persistence.saveDraft(text), 300);
    return () => window.clearTimeout(t);
  }, [text]);

  const body = text.trim();
  const canPost = body !== "" || files.length > 0;

  function post() {
    if (!canPost) return;
    setError(null);
    void createPost(
      body,
      files.map((f) => ({ name: f.name, size: f.size, mime: f.type, data: f })),
    );
    setText("");
    setFiles([]);
    persistence.saveDraft("");
  }

  return (
    <div
      className={dragging ? "composer over" : "composer"}
      onDragOver={(e) => {
        if (!e.dataTransfer.types.includes("Files")) return;
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        addFiles(Array.from(e.dataTransfer.files));
      }}
    >
      <textarea
        className="textarea"
        aria-label="New post"
        placeholder="Write a note. Markdown works."
        value={text}
        rows={3}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
            e.preventDefault();
            post();
          }
        }}
        onPaste={(e) => {
          const pasted = Array.from(e.clipboardData.files);
          if (pasted.length) {
            e.preventDefault();
            addFiles(pasted);
          }
        }}
      />
      {files.length > 0 && (
        <ul className="staged" aria-label="Files to attach">
          {files.map((f, i) => (
            <li key={`${f.name}-${i}`}>
              <span className="file-name">{f.name}</span>
              <span className="small muted">{fmtSize(f.size)}</span>
              <span className="spacer" />
              <button
                type="button"
                className="btn quiet icon"
                aria-label={`Remove ${f.name}`}
                onClick={() => setFiles(files.filter((_, j) => j !== i))}
              >
                <Icon name="close" />
              </button>
            </li>
          ))}
        </ul>
      )}
      {error && (
        <p className="small error" role="alert">
          {error}
        </p>
      )}
      <div className="composer-bar">
        <input
          ref={inputRef}
          type="file"
          multiple
          hidden
          onChange={(e) => {
            addFiles(Array.from(e.target.files ?? []));
            e.target.value = ""; // re-picking the same file must fire again
          }}
        />
        <button type="button" className="btn quiet" onClick={() => inputRef.current?.click()}>
          <Icon name="attach" />
          Attach files
        </button>
        <span className="spacer" />
        <button type="button" className="btn primary" disabled={!canPost} onClick={post}>
          Post
        </button>
      </div>
    </div>
  );
}
