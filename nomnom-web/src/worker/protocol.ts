// Message protocol between the main thread and the crypto Web Worker.
//
// The stream-cipher pass over a large attachment and the password stretch run
// in the worker so they never block the main thread; the main thread sends the
// already-derived feed key (hex) + a transferable ArrayBuffer and gets the
// result back the same way. Each request
// carries an `id`; the worker replies with zero or more `progress` then exactly
// one `result` or `error`.

import type { Attachment, Post } from "../crypto/feeds";

export type ProgressPhase = "xor" | "kdf";

export interface FeedSealReq {
  feedKeyHex: string;
  feedId: string;
  senderMemberId: string;
  senderSigPrivHex: string;
  senderSigPubHex: string;
  slotId: string;
  text: string;
  attachments: Attachment[];
  rev?: number;
  postedAt?: number;
  editedAt?: number;
}

export interface FeedOpenReq {
  feedKeyHex: string;
  feedId: string;
  blob: ArrayBuffer; // transferred in
  expectSlotId?: string;
  expectRev?: number;
}

/** Seal one attachment's bytes. */
export interface BlobSealReq {
  feedKeyHex: string;
  data: ArrayBuffer; // transferred in
}

/** Open one attachment and check it against what its post signed. */
export interface BlobOpenReq {
  feedKeyHex: string;
  blob: ArrayBuffer; // transferred in
  attachment: Pick<Attachment, "fs" | "ch">;
}

/** Stretch a channel password into its keys (see crypto/channel.ts). */
export interface DeriveChannelReq {
  password: string;
  relayUrl: string;
}

export interface DerivedChannel {
  feedId: string;
  authKeyHex: string;
  feedKeyHex: string;
}

export interface WorkerRequests {
  feedSeal: FeedSealReq;
  feedOpen: FeedOpenReq;
  blobSeal: BlobSealReq;
  blobOpen: BlobOpenReq;
  deriveChannel: DeriveChannelReq;
}

export interface WorkerResults {
  deriveChannel: DerivedChannel;
  feedSeal: { blob: ArrayBuffer };
  feedOpen: { post: Post };
  blobSeal: { blob: ArrayBuffer; fs: number; ch: string };
  blobOpen: { data: ArrayBuffer };
}

export type WorkerOp = keyof WorkerRequests;

export interface RequestEnvelope<Op extends WorkerOp> {
  id: number;
  op: Op;
  payload: WorkerRequests[Op];
}

// Distributed over WorkerOp so `switch (req.op)` narrows `req.payload`.
export type RequestMessage = { [Op in WorkerOp]: RequestEnvelope<Op> }[WorkerOp];

export type ResponseMessage =
  | { id: number; kind: "progress"; phase: ProgressPhase; fraction: number }
  | { id: number; kind: "result"; result: unknown }
  | { id: number; kind: "error"; error: string };
