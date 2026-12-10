// Main-thread proxy over the crypto Web Worker. Promise-per-request, keyed by id,
// with progress callbacks for seal/open. `cancel()` terminates the worker
// (killing any in-flight XOR) and lazily respawns it.

import type {
  RequestEnvelope,
  ResponseMessage,
  WorkerOp,
  WorkerRequests,
  WorkerResults,
  ProgressPhase,
  FeedSealReq,
  FeedOpenReq,
  BlobSealReq,
  BlobOpenReq,
  DeriveChannelReq,
  DerivedChannel,
} from "./protocol";

import type { Post } from "../crypto/feeds";

type ProgressFn = (phase: ProgressPhase, fraction: number) => void;

interface Pending {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  onProgress?: ProgressFn;
}

class CryptoClient {
  private worker: Worker | null = null;
  private nextId = 1;
  private pending = new Map<number, Pending>();

  private ensureWorker(): Worker {
    if (this.worker) return this.worker;
    const w = new Worker(new URL("./crypto.worker.ts", import.meta.url), { type: "module" });
    w.onmessage = (e: MessageEvent<ResponseMessage>) => this.onMessage(e.data);
    w.onerror = (e) => this.failAll(new Error(e.message || "crypto worker crashed"));
    this.worker = w;
    return w;
  }

  private onMessage(msg: ResponseMessage): void {
    const p = this.pending.get(msg.id);
    if (!p) return;
    if (msg.kind === "progress") {
      p.onProgress?.(msg.phase, msg.fraction);
    } else if (msg.kind === "result") {
      this.pending.delete(msg.id);
      p.resolve(msg.result);
    } else {
      this.pending.delete(msg.id);
      p.reject(new Error(msg.error));
    }
  }

  private failAll(err: Error): void {
    for (const p of this.pending.values()) p.reject(err);
    this.pending.clear();
  }

  private call<Op extends WorkerOp>(
    op: Op,
    payload: WorkerRequests[Op],
    opts: { transfer?: Transferable[]; onProgress?: ProgressFn } = {},
  ): Promise<WorkerResults[Op]> {
    const worker = this.ensureWorker();
    const id = this.nextId++;
    return new Promise<WorkerResults[Op]>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        onProgress: opts.onProgress,
      });
      const msg: RequestEnvelope<Op> = { id, op, payload };
      try {
        worker.postMessage(msg, opts.transfer ?? []);
      } catch (err) {
        // A terminated worker or un-cloneable payload must not leave an orphan
        // pending entry that never resolves — drop it and reject.
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  /** Terminate the worker (cancelling in-flight work) and reject all pending.
   * factoryReset depends on this fully tearing down, so we always terminate
   * the worker even when nothing is currently pending. */
  cancel(): void {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    this.failAll(new Error("cancelled"));
  }

  async feedSeal(req: FeedSealReq): Promise<ArrayBuffer> {
    return (await this.call("feedSeal", req)).blob;
  }

  async feedOpen(req: FeedOpenReq): Promise<Post> {
    return (await this.call("feedOpen", req, { transfer: [req.blob] })).post;
  }

  /** Seal an attachment. `req.data` is transferred (detached here). */
  blobSeal(req: BlobSealReq, onProgress?: ProgressFn): Promise<WorkerResults["blobSeal"]> {
    return this.call("blobSeal", req, { transfer: [req.data], onProgress });
  }

  /** Open an attachment. `req.blob` is transferred (detached here). */
  async blobOpen(req: BlobOpenReq, onProgress?: ProgressFn): Promise<ArrayBuffer> {
    return (await this.call("blobOpen", req, { transfer: [req.blob], onProgress })).data;
  }

  deriveChannel(req: DeriveChannelReq, onProgress?: ProgressFn): Promise<DerivedChannel> {
    return this.call("deriveChannel", req, { onProgress });
  }
}

export const cryptoClient = new CryptoClient();
