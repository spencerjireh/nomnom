// Crypto Web Worker. The crypto/ module is imported HERE so its heavy path (the
// stream cipher over big buffers) never runs on the main thread. Each request is
// handled statelessly; attachment bytes are transferred both ways.

/// <reference lib="webworker" />

import {
  blobOpen,
  blobSeal,
  bytesToHexDigest,
  deriveChannelKeys,
  feedOpen,
  feedSeal,
  hexToBytes,
} from "../crypto";
import type {
  RequestMessage,
  ResponseMessage,
  WorkerResults,
  ProgressPhase,
} from "./protocol";

const ctx = self as unknown as DedicatedWorkerGlobalScope;

function post(msg: ResponseMessage, transfer?: Transferable[]): void {
  ctx.postMessage(msg, transfer ?? []);
}

function progress(id: number, phase: ProgressPhase, fraction: number): void {
  post({ id, kind: "progress", phase, fraction });
}

/** The bytes of `b` as an ArrayBuffer of exactly that length (no copy when it
 * already is one), ready to transfer. */
function exactBuffer(b: Uint8Array): ArrayBuffer {
  if (b.byteOffset === 0 && b.byteLength === b.buffer.byteLength && b.buffer instanceof ArrayBuffer) {
    return b.buffer;
  }
  return b.slice().buffer as ArrayBuffer;
}

async function handle(req: RequestMessage): Promise<{ result: unknown; transfer: Transferable[] }> {
  const id = req.id;
  switch (req.op) {
    case "feedSeal": {
      const p = req.payload;
      const blob = await feedSeal({
        feedKey: hexToBytes(p.feedKeyHex),
        feedId: p.feedId,
        slotId: p.slotId,
        senderMemberId: p.senderMemberId,
        senderSigPrivHex: p.senderSigPrivHex,
        senderSigPubHex: p.senderSigPubHex,
        text: p.text,
        attachments: p.attachments,
        rev: p.rev,
        postedAt: p.postedAt,
        editedAt: p.editedAt,
      });
      const buf = exactBuffer(blob);
      return { result: { blob: buf } satisfies WorkerResults["feedSeal"], transfer: [buf] };
    }

    case "feedOpen": {
      const p = req.payload;
      const post = await feedOpen({
        feedKey: hexToBytes(p.feedKeyHex),
        feedId: p.feedId,
        blob: new Uint8Array(p.blob),
        expectSlotId: p.expectSlotId,
        expectRev: p.expectRev,
        // The blob was transferred into this worker: we own it exclusively and
        // discard it after this case, so decrypt in place instead of copying.
        mutateInPlace: true,
      });
      return { result: { post } satisfies WorkerResults["feedOpen"], transfer: [] };
    }

    case "blobSeal": {
      const p = req.payload;
      const sealed = await blobSeal({
        feedKey: hexToBytes(p.feedKeyHex),
        data: new Uint8Array(p.data), // ours: transferred in, encrypted in place
        onProgress: (fraction) => progress(id, "xor", fraction),
      });
      const buf = exactBuffer(sealed.blob);
      return {
        result: { blob: buf, fs: sealed.fs, ch: sealed.ch } satisfies WorkerResults["blobSeal"],
        transfer: [buf],
      };
    }

    case "blobOpen": {
      const p = req.payload;
      const data = await blobOpen({
        feedKey: hexToBytes(p.feedKeyHex),
        blob: new Uint8Array(p.blob),
        attachment: p.attachment,
        mutateInPlace: true,
        onProgress: (fraction) => progress(id, "xor", fraction),
      });
      // `data` is a view into the transferred blob; copy it out so the whole
      // backing store (header included) isn't what travels back.
      const buf = data.slice().buffer;
      return { result: { data: buf } satisfies WorkerResults["blobOpen"], transfer: [buf] };
    }

    case "deriveChannel": {
      const p = req.payload;
      const keys = await deriveChannelKeys(p.password, p.relayUrl, (fraction) =>
        progress(id, "kdf", fraction),
      );
      return {
        result: {
          feedId: keys.feedId,
          authKeyHex: bytesToHexDigest(keys.authKey),
          feedKeyHex: bytesToHexDigest(keys.feedKey),
        } satisfies WorkerResults["deriveChannel"],
        transfer: [],
      };
    }

    default: {
      const _exhaustive: never = req;
      throw new Error(`unknown op: ${JSON.stringify(_exhaustive)}`);
    }
  }
}

ctx.onmessage = async (e: MessageEvent<RequestMessage>) => {
  const req = e.data;
  try {
    const { result, transfer } = await handle(req);
    post({ id: req.id, kind: "result", result }, transfer);
  } catch (err) {
    post({ id: req.id, kind: "error", error: err instanceof Error ? err.message : String(err) });
  }
};
