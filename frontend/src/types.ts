export type SecurityEvent = {
  event_id: string;
  occurred_at: string;
  event_type: string;
  severity: string;
  action: string;
  reason_code: string | null;
  source_ip: string | null;
  principal_kind: string | null;
  principal_id: string | null;
  route: string | null;
  http_method: string | null;
  path: string | null;
  status_code: number | null;
  request_id: string | null;
  gateway_id: string | null;
  latency_us: number | null;
  rules: string[] | null;
  [key: string]: unknown;
};

export type Alert = {
  id: string;
  rule: string;
  title: string;
  severity: string;
  confidence: number;
  entity_kind: string;
  entity_id: string;
  event_count: number;
  first_seen: string;
  last_seen: string;
  routes: string[] | null;
  risk_score: number | null;
  status: "open" | "acknowledged" | "closed";
  resolution: string | null;
  evidence: unknown;
  [key: string]: unknown;
};

export type Risk = { entity_kind: string; entity_id: string; score: number; scored_at: string; signals: unknown };

export type Minute = { minute: string; action: string; count: number };

export type LiveTraffic = {
  at: string;
  per_second: Record<string, number>;
  p95_latency_ms: number | null;
  sample: SecurityEvent[];
};
