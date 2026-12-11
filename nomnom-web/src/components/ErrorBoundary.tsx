import { Component, type ReactNode } from "react";

/** Catches a crash while rendering, so a bug shows a way out and not a blank
 * page. The channel and its cached posts are untouched; reloading is safe. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error) {
    console.error("nomnom: render failed", error);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <main className="join">
        <div className="join-card" role="alert">
          <h1>Something went wrong</h1>
          <p className="muted">
            nomnom hit an error it did not expect. Your channel and posts are safe. Reloading
            usually fixes it.
          </p>
          <p className="small muted">{this.state.error.message}</p>
          <button type="button" className="btn primary" onClick={() => window.location.reload()}>
            Reload
          </button>
        </div>
      </main>
    );
  }
}
