// Parked long-polls. A request waits here until a writer wakes the set or its
// deadline passes; either way the caller queries again and answers.
//
// Waiters live only in memory. That is safe: a parked request is an RPC in
// flight, which keeps the object from hibernating, and if the object is
// evicted anyway the caller's RPC rejects and the client simply polls again.

import { MAX_BUDGET_MS } from "./http";

interface Waiter {
  resolve: () => void;
  timer: ReturnType<typeof setTimeout>;
}

export class Waiters {
  private set = new Set<Waiter>();

  wait(waitMs: number): Promise<void> {
    const ms = Math.min(Math.max(waitMs, 0), MAX_BUDGET_MS);
    return new Promise<void>((resolve) => {
      const w: Waiter = {
        resolve,
        timer: setTimeout(() => {
          this.set.delete(w);
          resolve();
        }, ms),
      };
      this.set.add(w);
    });
  }

  wake(): void {
    for (const w of this.set) {
      clearTimeout(w.timer);
      w.resolve();
    }
    this.set.clear();
  }
}
