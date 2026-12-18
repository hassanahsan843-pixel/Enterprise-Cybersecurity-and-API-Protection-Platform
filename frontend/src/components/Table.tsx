import { useState, type ReactNode } from "react";
import { ApiError } from "../api";

export type Column<T> = { label: string; value: (row: T) => ReactNode; mono?: boolean };

// A dense table. Every value is rendered by React, as text.
export function Table<T>({
  rows, columns, label, rowKey, onOpen, empty = "Nothing to show.",
}: {
  rows: T[];
  columns: Column<T>[];
  label: string;
  rowKey: (row: T) => string;
  onOpen?: (row: T) => void;
  empty?: string;
}) {
  if (rows.length === 0) return <p className="muted">{empty}</p>;
  return (
    // Focusable when its rows are not, so a keyboard can scroll it.
    <div className="table-wrap" {...(onOpen ? {} : { tabIndex: 0, role: "region", "aria-label": label })}>
      <table aria-label={label}>
        <thead>
          <tr>{columns.map((c) => <th key={c.label}>{c.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr
              key={rowKey(row)}
              className={onOpen ? "clickable" : undefined}
              tabIndex={onOpen ? 0 : undefined}
              onClick={onOpen ? () => onOpen(row) : undefined}
              onKeyDown={onOpen ? (k) => { if (k.key === "Enter") { k.preventDefault(); onOpen(row); } } : undefined}
            >
              {columns.map((c) => <td key={c.label} className={c.mono ? "mono" : undefined}>{c.value(row)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// A JSON value, shown as text.
export function Json({ value }: { value: unknown }) {
  return <pre className="evidence">{JSON.stringify(value, null, 2)}</pre>;
}

// Runs a change and keeps its error; `done` reloads what it changed.
export function useAction(done?: () => void) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function run(change: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await change();
      done?.();
      return true;
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Something went wrong");
      return false;
    } finally {
      setBusy(false);
    }
  }
  const shown = error ? <p className="error" role="alert">{error}</p> : null;
  return { run, busy, error: shown };
}

export function Tabs({ tabs, current, onChange }: { tabs: [string, string][]; current: string; onChange: (key: string) => void }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map(([key, label]) => (
        <button key={key} role="tab" aria-selected={current === key} className={current === key ? "on" : undefined} onClick={() => onChange(key)}>
          {label}
        </button>
      ))}
    </div>
  );
}
