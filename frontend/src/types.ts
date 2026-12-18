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

export type Incident = {
  id: string;
  title: string;
  severity: string;
  status: "open" | "investigating" | "contained" | "resolved" | "closed";
  summary: string;
  assignee: string | null;
  resolution: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  alert_count?: number;
};

export type Evidence = {
  id: string;
  seq: number;
  kind: string;
  body: Record<string, unknown>;
  added_by: string;
  added_at: string;
  previous: string | null;
  hash: string;
};

export type ResponseAction = {
  id: string;
  kind: string;
  target: string;
  minutes: number | null;
  reason: string;
  state: "proposed" | "executed" | "rejected" | "cancelled" | "failed";
  proposed_by: string;
  proposed_at: string;
  decided_by: string | null;
  decided_at: string | null;
  comment: string | null;
  result: Record<string, unknown> | null;
};

export type IncidentDetail = Incident & { alerts: Alert[]; evidence: Evidence[]; responses: ResponseAction[] };

export type Minute = { minute: string; action: string; count: number };

export type LiveTraffic = {
  at: string;
  per_second: Record<string, number>;
  p95_latency_ms: number | null;
  sample: SecurityEvent[];
};
