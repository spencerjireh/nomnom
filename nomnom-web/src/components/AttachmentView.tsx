import { useEffect, useRef, useState } from "react";
import { attachmentBytes, downloadAttachment } from "../state/actions";
import { inlineImageType, looksViewable } from "../feedView";
import { friendlyRelayMessage } from "../relay/errors";
import { looksLikeMarkdown, looksLikeText, decodePreview } from "../textPreview";
import { fmtSize } from "../util/format";
import { Lightbox, TextViewer } from "./Viewer";
import type { Attachment } from "../crypto/feeds";
import type { FeedPost } from "../types";

/** True once the element has been near the viewport. Images load then, not
 * when the feed mounts, so a long feed does not fetch every picture at once. */
function useSeen<T extends Element>(): [React.RefObject<T>, boolean] {
  const ref = useRef<T>(null);
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el || seen) return;
    if (typeof IntersectionObserver === "undefined") {
      setSeen(true);
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) setSeen(true);
      },
      { rootMargin: "300px" },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [seen]);
  return [ref, seen];
}

/** One attached file. A small image shows inline and opens larger on a click;
 * anything else is a row with its name, size and Download (plus View, for
 * text). The bytes are fetched when first needed and checked against what the
 * post's author signed. */
export function AttachmentView({ post, att }: { post: FeedPost; att: Attachment }) {
  const imageType = inlineImageType(att);
  const [ref, seen] = useSeen<HTMLDivElement>();
  const [imageUrl, setImageUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState<"idle" | "download" | "view">("idle");
  const [error, setError] = useState<string | null>(null);
  const [viewing, setViewing] = useState<ArrayBuffer | null>(null);
  const [enlarged, setEnlarged] = useState(false);

  useEffect(() => {
    if (!imageType || !seen) return;
    let url: string | null = null;
    let gone = false;
    attachmentBytes(post, att).then(
      (data) => {
        if (gone) return;
        url = URL.createObjectURL(new Blob([data], { type: imageType }));
        setImageUrl(url);
      },
      (e: unknown) => !gone && setError(friendlyRelayMessage(e)),
    );
    return () => {
      gone = true;
      if (url) URL.revokeObjectURL(url);
    };
    // The attachment's identity is its post and blob id; the objects change
    // on every sync step.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [post.sid, att.bid, imageType, seen]);

  async function download() {
    setBusy("download");
    setError(null);
    try {
      await downloadAttachment(post, att);
    } catch (e) {
      setError(friendlyRelayMessage(e));
    } finally {
      setBusy("idle");
    }
  }

  async function view() {
    setBusy("view");
    setError(null);
    try {
      const data = await attachmentBytes(post, att);
      if (!looksLikeText(data)) throw new Error("This file is not text. Download it instead.");
      setViewing(data);
    } catch (e) {
      setError(friendlyRelayMessage(e));
    } finally {
      setBusy("idle");
    }
  }

  return (
    <div className="attachment" ref={ref}>
      {imageType && imageUrl && (
        <button type="button" className="thumb" aria-label={`Enlarge ${att.fn}`} onClick={() => setEnlarged(true)}>
          <img src={imageUrl} alt={att.fn} />
        </button>
      )}
      <div className="file-row">
        <span className="file-name">{att.fn}</span>
        <span className="small muted">{fmtSize(att.fs)}</span>
        <span className="spacer" />
        {looksViewable(att) && (
          <button type="button" className="btn compact" disabled={busy !== "idle"} onClick={view}>
            {busy === "view" ? "Opening…" : "View"}
          </button>
        )}
        <button type="button" className="btn compact" disabled={busy !== "idle"} onClick={download}>
          {busy === "download" ? "Downloading…" : "Download"}
        </button>
      </div>
      {error && (
        <p className="small error" role="alert">
          {error}
        </p>
      )}
      {viewing && (
        <TextViewer
          name={att.fn}
          bytes={att.fs}
          body={viewing}
          isMarkdown={looksLikeMarkdown(att.fn, decodePreview(viewing).text)}
          onClose={() => setViewing(null)}
        />
      )}
      {enlarged && imageUrl && (
        <Lightbox name={att.fn} url={imageUrl} onDownload={download} onClose={() => setEnlarged(false)} />
      )}
    </div>
  );
}
