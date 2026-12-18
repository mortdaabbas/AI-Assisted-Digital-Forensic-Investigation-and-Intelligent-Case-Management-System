import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, RefreshCw, RotateCcw } from "lucide-react";

interface Props {
  children: ReactNode;
}

interface State {
  error: Error | null;
  info: ErrorInfo | null;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null, info: null };

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    this.setState({ error, info });
    // Keep the failure visible in the webview console for local diagnostics.
    console.error("Workstation render error", error, info);
  }

  private reset = () => {
    this.setState({ error: null, info: null });
  };

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="flex min-h-[60vh] items-center justify-center px-4 py-10">
        <div className="panel w-full max-w-2xl p-6">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-coral-400/25 bg-coral-500/10 text-coral-300">
              <AlertTriangle className="h-5 w-5" />
            </span>
            <div>
              <div className="eyebrow text-coral-300">Interface error</div>
              <h1 className="display text-lg font-semibold text-mist-50">This screen could not be rendered</h1>
            </div>
          </div>
          <p className="mt-3 text-xs leading-relaxed text-mist-400">
            The workstation caught an unexpected rendering error. No database change, scan or model promotion was attempted
            by this failure. You can retry this screen or reload the interface; your local data remains untouched.
          </p>
          <pre className="scroll-slim mt-4 max-h-52 overflow-auto rounded-xl border border-white/8 bg-ink-950/70 p-3 font-mono text-[11px] leading-relaxed text-coral-200">
            {this.state.error.message || String(this.state.error)}
            {this.state.info?.componentStack ? `\n${this.state.info.componentStack}` : ""}
          </pre>
          <div className="mt-4 flex flex-wrap gap-2">
            <button type="button" className="btn btn-primary !py-1.5 !text-[11px]" onClick={this.reset}>
              <RotateCcw className="h-3.5 w-3.5" /> Try this screen again
            </button>
            <button type="button" className="btn !py-1.5 !text-[11px]" onClick={() => window.location.reload()}>
              <RefreshCw className="h-3.5 w-3.5" /> Reload workstation
            </button>
          </div>
        </div>
      </div>
    );
  }
}
