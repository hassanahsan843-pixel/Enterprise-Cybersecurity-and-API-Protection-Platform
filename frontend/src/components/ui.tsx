import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError } from "../api";

// Loads data, and loads it again when its inputs change or on request.
export function useLoad<T>(load: () => Promise<T>, inputs: unknown[]) {
  const [state, setState] = useState<{ data: T | null; error: string | null; loading: boolean }>({
    data: null,
    error: null,
    loading: true,
  });
  const [round, setRound] = useState(0);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(load, inputs);
  useEffect(() => {
    let current = true;
    setState((s) => ({ ...s, loading: true }));
    run()
      .then((data) => current && setState({ data, error: null, loading: false }))
      .catch((e: unknown) => {
        if (!current) return;
        const message = e instanceof ApiError && e.status === 403 ? "Your role may not see this." : (e as Error).message;
        setState({ data: null, error: message, loading: false });
      });
    return () => {
      current = false;
    };
  }, [run, round]);
  return { ...state, reload: () => setRound((r) => r + 1) };
}

export function Tile({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className="panel tile">
      <div className={`value ${tone ?? ""}`}>{value}</div>
      <div className="label">{label}</div>
    </div>
  );
}

export function Status({ loading, error, empty }: { loading: boolean; error: string | null; empty?: boolean }) {
  if (loading) return <p className="muted" aria-live="polite">Loading…</p>;
  if (error) return <p className="error" role="alert">{error}</p>;
  if (empty) return <p className="muted">Nothing to show.</p>;
  return null;
}

const TONES: Record<string, string> = {
  ALLOWED: "ok", BLOCKED: "bad", MONITORED: "warn", CHALLENGED: "warn",
  CRITICAL: "bad", HIGH: "bad", MEDIUM: "warn", LOW: "info",
  open: "bad", acknowledged: "warn", closed: "ok",
};

export function Badge({ value, label }: { value: string; label?: string }) {
  return <span className={`badge ${TONES[value] ?? "info"}`}>{label ?? value}</span>;
}

// A side panel for details. A native dialog: focus is held inside and Escape closes it.
export function Drawer({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    // Back to where the reader was, such as the row that opened it.
    const before = document.activeElement as HTMLElement | null;
    if (dialog && !dialog.open) dialog.showModal?.();
    return () => {
      dialog?.close?.();
      if (before?.isConnected) before.focus();
    };
  }, []);
  return (
    <dialog ref={ref} className="drawer" aria-label={title} onClose={onClose} onCancel={onClose}>
      <div className="toolbar" style={{ justifyContent: "space-between" }}>
        <h1>{title}</h1>
        <button onClick={onClose} aria-label="Close details">
          Close
        </button>
      </div>
      {children}
    </dialog>
  );
}

// Fields of a record, as text. Values are never interpreted as markup.
export function Fields({ record }: { record: Record<string, unknown> }) {
  return (
    <dl className="fields">
      {Object.entries(record).map(([k, v]) => (
        <div key={k} style={{ display: "contents" }}>
          <dt>{k}</dt>
          <dd>{v === null || v === undefined ? "–" : typeof v === "object" ? JSON.stringify(v) : String(v)}</dd>
        </div>
      ))}
    </dl>
  );
}
