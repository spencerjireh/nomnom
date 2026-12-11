import { useMemo, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { fmtSize } from "../util/format";
import { decodePreview, decodeText, FULL_VIEW_CAP_BYTES } from "../textPreview";
import { Dialog } from "./Dialog";

/** Rendered markdown. Raw HTML in the source is escaped by react-markdown's
 * defaults; images become links, so rendering never fetches a remote URL by
 * itself (that would tell the image's host the post was read). */
export function MarkdownBody({ text }: { text: string }) {
  return (
    <div className="md">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          a: ({ node: _node, ...props }) => (
            <a {...props} target="_blank" rel="noopener noreferrer" />
          ),
          img: ({ node: _node, src, alt }) => (
            <a href={typeof src === "string" ? src : undefined} target="_blank" rel="noopener noreferrer">
              [image{alt ? `: ${alt}` : ""}]
            </a>
          ),
        }}
      >
        {text}
      </ReactMarkdown>
    </div>
  );
}

/** A text attachment, opened to read. Markdown can be shown rendered or raw. */
export function TextViewer({
  name,
  bytes,
  body,
  isMarkdown,
  onClose,
}: {
  name: string;
  bytes: number;
  body: ArrayBuffer;
  isMarkdown: boolean;
  onClose: () => void;
}) {
  const [rendered, setRendered] = useState(true);
  const [copied, setCopied] = useState<"idle" | "ok" | "err">("idle");
  const view = useMemo(() => decodePreview(body, FULL_VIEW_CAP_BYTES), [body]);

  async function copyText() {
    try {
      await navigator.clipboard.writeText(decodeText(body));
      setCopied("ok");
    } catch {
      setCopied("err");
    }
    window.setTimeout(() => setCopied("idle"), 1600);
  }

  return (
    <Dialog
      title={name}
      large
      onClose={onClose}
      actions={
        <>
          {isMarkdown && (
            <button type="button" className="btn compact" aria-pressed={!rendered} onClick={() => setRendered((r) => !r)}>
              {rendered ? "Show raw" : "Show rendered"}
            </button>
          )}
          <button type="button" className="btn compact" onClick={copyText}>
            {copied === "ok" ? "Copied" : copied === "err" ? "Copy failed" : "Copy text"}
          </button>
        </>
      }
    >
      <div>
        {rendered && isMarkdown ? (
          <MarkdownBody text={view.text} />
        ) : (
          <pre className="viewer-text">{view.text}</pre>
        )}
        <p className="small muted">
          {fmtSize(bytes)}
          {view.truncated &&
            `. Showing the first ${Math.round(FULL_VIEW_CAP_BYTES / (1024 * 1024))} MB; Copy text takes the whole file.`}
        </p>
      </div>
    </Dialog>
  );
}

/** An attached image at full size. */
export function Lightbox({
  name,
  url,
  onDownload,
  onClose,
}: {
  name: string;
  url: string;
  onDownload: () => void;
  onClose: () => void;
}) {
  return (
    <Dialog
      title={name}
      large
      onClose={onClose}
      actions={
        <button type="button" className="btn compact" onClick={onDownload}>
          Download
        </button>
      }
    >
      <img className="lightbox-image" src={url} alt={name} />
    </Dialog>
  );
}
