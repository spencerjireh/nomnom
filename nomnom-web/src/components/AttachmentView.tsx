import { useEffect, useRef, useState } from "react";
import { attachmentBytes, downloadAttachment } from "../state/actions";
import { inlineImageType, looksViewable } from "../feedView";
import { looksLikeMarkdown, looksLikeText, decodePreview } from "../textPreview";
import { fmtSize } from "../util/format";
import { ViewerOverlay } from "./Viewer";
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

/** One attached file: a small image shows inline; anything else is a row with
 * its name, size, and download (plus view, for text). The bytes are fetched
 * when first needed and checked against what the post's author signed. */
export function AttachmentView({ post, att }: { post: FeedPost; att: Attachment }) {
  const imageType = inlineImageType(att);
  const [ref, seen] = useSeen<HTMLDivElement>();
  const [imageUrl, setImageUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState<"idle" | "download" | "view">("idle");
  const [error, setError] = useState<string | null>(null);
  const [viewing, setViewing] = useState<ArrayBuffer | null>(null);
  const [rendered, setRendered] = useState(true);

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
      (e: Error) => !gone && setError(e.message),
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
      setError((e as Error).message);
    } finally {
      setBusy("idle");
    }
  }

  async function view() {
    setBusy("view");
    setError(null);
    try {
      const data = await attachmentBytes(post, att);
      if (!looksLikeText(data)) throw new Error("this file is not text; download it instead");
      setViewing(data);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy("idle");
    }
  }

  return (
    <div className="attachment" ref={ref}>
      {imageType && imageUrl && (
        <button type="button" className="attachment-image" onClick={download} title="download">
          <img src={imageUrl} alt={att.fn} />
        </button>
      )}
      <div className="attachment-row">
        <span className="row-name attachment-name">{att.fn}</span>
        <span className="dim small">· {fmtSize(att.fs)}</span>
        {looksViewable(att) && (
          <button type="button" className="chip" disabled={busy !== "idle"} onClick={view}>
            {busy === "view" ? "opening…" : "view"}
          </button>
        )}
        <button type="button" className="chip" disabled={busy !== "idle"} onClick={download}>
          {busy === "download" ? "downloading…" : "download"}
        </button>
      </div>
      {error && <p className="err small attachment-error">{error}</p>}
      {viewing && (
        <ViewerOverlay
          name={att.fn}
          bytes={att.fs}
          body={viewing}
          isMarkdown={looksLikeMarkdown(att.fn, decodePreview(viewing).text)}
          rendered={rendered}
          onToggleRendered={() => setRendered((r) => !r)}
          onClose={() => setViewing(null)}
        />
      )}
    </div>
  );
}
