import { useEffect, useRef, useState } from "react";
import type { LiveTraffic, SecurityEvent } from "./types";

const KEEP = 200; // rows the live table holds

// The live stream from the control plane. It sends counts each second and a
// small sample of events, so the page stays responsive at any request rate.
export function useLiveTraffic(enabled = true) {
  const [latest, setLatest] = useState<LiveTraffic | null>(null);
  const [rows, setRows] = useState<SecurityEvent[]>([]);
  const [state, setState] = useState<"connecting" | "live" | "ended" | "offline">("connecting");
  const paused = useRef(false);

  useEffect(() => {
    if (!enabled || typeof EventSource === "undefined") return;
    const source = new EventSource("/api/v1/stream/traffic", { withCredentials: true });
    source.addEventListener("open", () => setState("live"));
    source.addEventListener("error", () => setState(source.readyState === EventSource.CLOSED ? "ended" : "offline"));
    source.addEventListener("traffic", (e) => {
      const data = JSON.parse((e as MessageEvent<string>).data) as LiveTraffic;
      setLatest(data);
      if (!paused.current && data.sample.length) {
        setRows((old) => {
          const shown = new Set(old.map((e) => e.event_id));
          const fresh = data.sample.filter((e) => !shown.has(e.event_id)).reverse();
          return fresh.length ? [...fresh, ...old].slice(0, KEEP) : old;
        });
      }
    });
    source.addEventListener("end", () => {
      source.close();
      setState("ended");
    });
    return () => source.close();
  }, [enabled]);

  return {
    latest,
    rows,
    state,
    setPaused: (value: boolean) => {
      paused.current = value;
    },
  };
}
