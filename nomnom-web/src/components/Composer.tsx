import { useRef, useState } from "react";
import { MAX_PAYLOAD_BYTES } from "../config";
import { POST_MAX_ATTACHMENTS } from "../crypto/constants";
import { createPost } from "../state/actions";
import { useSending } from "../state/store";
import { fmtSize } from "../util/format";

/** Where posts are written: markdown text, any number of files, or both, sent
 * as one post. Files can be dropped anywhere on it or pasted into the text.
 * Ctrl/Cmd+Enter posts. The draft is kept if publishing fails. */
export function Composer() {
  const sending = useSending();
  const [text, setText] = useState("");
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
        `too big (limit is ${fmtSize(MAX_PAYLOAD_BYTES)}): ${tooBig.map((f) => f.name).join(", ")}`,
      );
    }
    if (next.length > POST_MAX_ATTACHMENTS) {
      problems.push(`a post holds at most ${POST_MAX_ATTACHMENTS} files; the rest were left out`);
      next = next.slice(0, POST_MAX_ATTACHMENTS);
    }
    setError(problems.length ? problems.join(". ") : null);
    setFiles(next);
  }

  const body = text.trim();
  const canPost = !sending && (body !== "" || files.length > 0);

  async function post() {
    if (!canPost) return;
    setError(null);
    const ok = await createPost(
      body,
      files.map((f) => ({ name: f.name, size: f.size, mime: f.type, read: () => f.arrayBuffer() })),
    );
    if (ok) {
      setText("");
      setFiles([]);
    }
  }

  return (
    <div
      className={dragging ? "composer over" : "composer"}
      onDragOver={(e) => {
        if (!e.dataTransfer.types.includes("Files")) return;
        e.preventDefault();
        if (!sending) setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        if (!sending) addFiles(Array.from(e.dataTransfer.files));
      }}
    >
      <textarea
        className="textbox composer-text"
        aria-label="new post"
        placeholder="write a note… markdown works, #tags too"
        value={text}
        disabled={sending}
        rows={3}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
            e.preventDefault();
            void post();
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
        <ul className="staged-list" role="list" aria-label="files to attach">
          {files.map((f, i) => (
            <li key={`${f.name}-${i}`} className="staged-file">
              <span className="row-name">{f.name}</span>
              <span className="dim small">· {fmtSize(f.size)}</span>
              <button
                type="button"
                className="chip danger staged-remove"
                aria-label={`remove ${f.name}`}
                disabled={sending}
                onClick={() => setFiles(files.filter((_, j) => j !== i))}
              >
                ✕
              </button>
            </li>
          ))}
        </ul>
      )}
      {error && <p className="err small composer-error">{error}</p>}
      <div className="composer-bar">
        <input
          ref={inputRef}
          type="file"
          multiple
          hidden
          disabled={sending}
          onChange={(e) => {
            addFiles(Array.from(e.target.files ?? []));
            e.target.value = ""; // re-picking the same file must fire again
          }}
        />
        <button
          type="button"
          className="chip"
          disabled={sending}
          onClick={() => inputRef.current?.click()}
        >
          attach files
        </button>
        <span className="dim small composer-hint">or drop them here</span>
        <button type="button" className="btn primary composer-post" disabled={!canPost} onClick={post}>
          {sending ? "posting…" : "post"}
        </button>
      </div>
    </div>
  );
}
