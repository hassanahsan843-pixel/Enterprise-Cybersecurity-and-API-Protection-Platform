"""Table descriptions for queries. The migrations in /database own the schema."""

from sqlalchemy import (
    TIMESTAMP,
    BigInteger,
    Boolean,
    Column,
    Date,
    FetchedValue,
    Float,
    Integer,
    LargeBinary,
    MetaData,
    Table,
    Text,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, CIDR, JSONB

metadata = MetaData()


def _t(name: str, *columns: Column) -> Table:
    return Table(name, metadata, *columns)


def _id() -> Column:
    return Column("id", Uuid, primary_key=True, server_default=text("uuidv7()"))


def _ts(name: str) -> Column:
    return Column(name, TIMESTAMP(timezone=True), server_default=text("now()"))


def _c(name: str, kind=Text) -> Column:
    return Column(name, kind)


tenants = _t("tenants", _id(), _c("slug"), _c("name"), _c("status"), _ts("created_at"))
tenant_hosts = _t("tenant_hosts", _c("host"), _c("tenant_id", Uuid))
tenant_issuers = _t("tenant_issuers", _c("issuer"), _c("tenant_id", Uuid), _c("audience"), _c("jwks_url"))
apis = _t(
    "api_inventory", _id(), _c("tenant_id", Uuid), _c("name"), _c("upstream"), _c("owner_team"),
    _c("environment"), _c("classification"), _ts("created_at"), _ts("updated_at"),
    Column("discovery_until", TIMESTAMP(timezone=True)),
)  # fmt: skip
specifications = _t(
    "api_specifications", _id(), _c("tenant_id", Uuid), _c("api_id", Uuid), _c("version", Integer),
    _c("sha256"), _c("document", JSONB), _c("created_by"), _ts("created_at"),
)  # fmt: skip
endpoints = _t(
    "api_endpoints", _id(), _c("tenant_id", Uuid), _c("api_id", Uuid), _c("method"), _c("path"),
    _c("route_class"), _c("deprecated", Boolean),
)  # fmt: skip
credentials = _t(
    "api_credentials", _id(), _c("tenant_id", Uuid), _c("name"), _c("key_id"), _c("secret_hash"),
    _c("roles", ARRAY(Text)), Column("expires_at", TIMESTAMP(timezone=True)),
    Column("revoked_at", TIMESTAMP(timezone=True)), _c("created_by"), _ts("created_at"),
)  # fmt: skip
policies = _t(
    "security_policies", _id(), _c("tenant_id", Uuid), _c("name"), _c("active_version", Uuid),
    _c("created_by"), _ts("created_at"), _ts("updated_at"),
)  # fmt: skip
versions = _t(
    "policy_versions", _id(), _c("tenant_id", Uuid), _c("policy_id", Uuid), _c("version", Integer),
    _c("definition", JSONB), _c("enabled", Boolean), Column("content_hash", Text, FetchedValue()),
    _c("reason"), _c("created_by"), _ts("created_at"),
)  # fmt: skip
approvals = _t(
    "policy_approvals", _c("tenant_id", Uuid), _c("version_id", Uuid), _c("content_hash"), _c("author"),
    _c("approver"), _c("decision"), _c("comment"), _ts("decided_at"),
)  # fmt: skip
revocations = _t(
    "token_revocations", _id(), _c("tenant_id", Uuid), _c("kind"), _c("value"), _c("reason"),
    _ts("revoked_at"), _ts("expires_at"), _c("created_by"),
)  # fmt: skip
upstreams = _t(
    "upstreams", _c("name"), _c("tenant_id", Uuid), _c("host"), _c("port", Integer), _c("created_by"),
    _ts("created_at"),
)  # fmt: skip
members = _t(
    "operator_members", _id(), _c("tenant_id", Uuid), _c("email"), _c("subject"), _c("role"),
    _c("created_by"), _ts("created_at"),
)  # fmt: skip
sessions = _t(
    "operator_sessions", _id(), _c("client"), _c("id_hash"), _c("member_id", Uuid), _c("idp_session"), _c("csrf"),
    _c("refresh_token"), _ts("auth_time"), _ts("created_at"), _ts("last_seen"), _ts("refreshed_at"),
)  # fmt: skip
overrides = _t(
    "policy_overrides", _id(), _c("tenant_id", Uuid), _c("policy_id", Uuid), _c("version_id", Uuid),
    _c("reason"), _c("created_by"), _ts("created_at"), _ts("expires_at"), _ts("ended_at"),
)  # fmt: skip
gateway_nodes = _t(
    "gateway_nodes",
    _c("node_id"),
    _c("bundle_seq", BigInteger),
    Column("last_seen", TIMESTAMP(timezone=True)),
    _c("clock_offset_ms", Integer),
    _c("spool_pct", Integer),
)  # fmt: skip
events = _t(
    "security_events", _c("schema_version", Integer), _c("event_id", Uuid), _c("tenant_id", Uuid),
    Column("occurred_at", TIMESTAMP(timezone=True)), _c("event_type"), _c("severity"), _c("action"),
    _c("reason_code"), _c("source_ip"), _c("principal_kind"), _c("principal_id"), _c("api_id", Uuid),
    _c("route"), _c("http_method"), _c("path"), _c("status_code", Integer), _c("policy_id", Uuid),
    _c("request_id"), _c("gateway_id"), _c("latency_us", BigInteger),
    _c("principal_roles", ARRAY(Text)), _c("rules", ARRAY(Text)), _c("request_bytes", BigInteger),
    _c("user_agent_hash"),
)  # fmt: skip
rules = _t("detection_rules", _c("id"), _c("version", Integer), _c("definition", JSONB), _ts("updated_at"))
rule_settings = _t(
    "rule_settings", _c("tenant_id", Uuid), _c("rule"), _c("enabled", Boolean), _c("threshold", Integer),
    _c("updated_by"), _ts("updated_at"),
)  # fmt: skip
suppressions = _t(
    "suppressions", _id(), _c("tenant_id", Uuid), _c("rule"), _c("entity_kind"), _c("entity_id"),
    _c("reason"), _c("created_by"), _ts("created_at"), _ts("expires_at"),
)  # fmt: skip
observed = _t(
    "observed_endpoints", _id(), _c("tenant_id", Uuid), _c("api_id", Uuid), _c("template"), _c("sample_path"),
    _c("state"), _c("methods", ARRAY(Text)), _c("requests", BigInteger), _ts("first_seen"), _ts("last_seen"),
    Column("checked_at", TIMESTAMP(timezone=True)),
)  # fmt: skip
snapshots = _t(
    "posture_snapshots", _c("tenant_id", Uuid), _c("api_id", Uuid), Column("day", Date), _c("score", Integer),
    _c("deductions", JSONB),
)  # fmt: skip
scan_targets = _t(
    "scan_targets", _c("tenant_id", Uuid), _c("upstream"), _c("token"), _c("requested_by"), _ts("created_at"),
    Column("proven_at", TIMESTAMP(timezone=True)),
)  # fmt: skip
scans = _t(
    "scans", _id(), _c("tenant_id", Uuid), _c("api_id", Uuid), _c("upstream"), _c("tool"), _c("route"),
    _c("allow_writes", Boolean), _c("max_requests", Integer), _c("state"), _c("reason"), _c("identities"),
    _c("requests", Integer), _c("coverage", JSONB), _c("created_by"), _ts("created_at"),
    Column("heartbeat_at", TIMESTAMP(timezone=True)), Column("finished_at", TIMESTAMP(timezone=True)),
)  # fmt: skip
findings = _t(
    "findings", _id(), _c("tenant_id", Uuid), _c("scan_id", Uuid), _c("test"), _c("method"), _c("path"),
    _c("confirmed", Boolean), _c("evidence", JSONB), _c("detail", JSONB(none_as_null=True)), _ts("created_at"),
)  # fmt: skip
decisions = _t(
    "issue_decisions", _c("tenant_id", Uuid), _c("api_id", Uuid), _c("issue"), _c("decision"), _c("reason"),
    Column("until", TIMESTAMP(timezone=True)), _c("decided_by"), _ts("decided_at"),
)  # fmt: skip
scanner_switch = _t(
    "scanner_switch", _c("enabled", Boolean), _c("changed_by"), _ts("changed_at"),
)  # fmt: skip
alerts = _t(
    "alerts", _id(), _c("tenant_id", Uuid), _c("rule"), _c("rule_version", Integer), _c("title"),
    _c("severity"), _c("confidence", Integer), _c("entity_kind"), _c("entity_id"),
    _c("event_count", BigInteger), _ts("first_seen"), _ts("last_seen"), _c("routes", ARRAY(Text)),
    _c("sample_events", ARRAY(Uuid)), _c("evidence", JSONB), _c("risk_score", Integer), _ts("created_at"),
    _c("status"), _c("resolution"), _c("comment"), _c("handled_by"),
    Column("handled_at", TIMESTAMP(timezone=True)),
)  # fmt: skip
risk_scores = _t(
    "risk_scores", _c("tenant_id", Uuid), _c("entity_kind"), _c("entity_id"), _c("score", Integer),
    _ts("scored_at"), _c("signals", JSONB),
)  # fmt: skip
risk_resets = _t(
    "risk_resets", _id(), _c("tenant_id", Uuid), _c("entity_kind"), _c("entity_id"), _c("reason"),
    _c("created_by"), _ts("created_at"),
)  # fmt: skip
audit_logs = _t(
    "audit_logs", _id(), Column("seq", BigInteger, FetchedValue()), _c("tenant_id", Uuid), _ts("occurred_at"), _c("actor"), _c("action"),
    _c("target_type"), _c("target_id"), _c("detail", JSONB),
)  # fmt: skip
models = _t(
    "model_registry", _id(), _c("name"), _c("version", Integer), _c("sha256"), _c("content", LargeBinary),
    _c("output"), _c("entity_kind"), _c("inputs", ARRAY(Text)), _c("classes", ARRAY(Text)),
    _c("threshold", Float), _c("dataset"), _c("code_commit"), _c("metrics", JSONB), _c("reference", JSONB),
    _c("state"), _c("uploaded_by"), _c("approved_by"), Column("approved_at", TIMESTAMP(timezone=True)),
    _c("reason"), _ts("created_at"), _ts("updated_at"),
)  # fmt: skip
predictions = _t(
    "model_predictions", _c("tenant_id", Uuid), _c("model_id", Uuid), _c("entity_kind"), _c("entity_id"),
    _ts("window_start"), _c("score", Float), _c("label"), _c("flagged", Boolean), _c("active", Boolean),
    _ts("created_at"),
)  # fmt: skip
drift = _t(
    "model_drift", _c("model_id", Uuid), _ts("computed_at"), _c("rows", Integer), _c("psi", JSONB),
    _c("flagged_share", Float),
)  # fmt: skip
incidents = _t(
    "incidents", _id(), _c("tenant_id", Uuid), _c("title"), _c("severity"), _c("status"), _c("summary"),
    _c("assignee"), _c("resolution"), _c("created_by"), _ts("created_at"), _ts("updated_at"),
    Column("closed_at", TIMESTAMP(timezone=True)),
)  # fmt: skip
incident_alerts = _t(
    "incident_alerts", _c("tenant_id", Uuid), _c("incident_id", Uuid), _c("alert_id", Uuid), _c("added_by"),
    _ts("added_at"),
)  # fmt: skip
evidence = _t(
    "incident_evidence", _id(), Column("seq", BigInteger, FetchedValue()), _c("tenant_id", Uuid),
    _c("incident_id", Uuid), _c("kind"), _c("body", JSONB), _c("added_by"), _ts("added_at"), _c("previous"),
    Column("hash", Text, FetchedValue()),
)  # fmt: skip
responses = _t(
    "response_actions", _id(), _c("tenant_id", Uuid), _c("incident_id", Uuid), _c("kind"), _c("target"),
    _c("minutes", Integer), _c("reason"), _c("state"), _c("proposed_by"), _ts("proposed_at"), _c("decided_by"),
    Column("decided_at", TIMESTAMP(timezone=True)), _c("comment"), _c("result", JSONB),
)  # fmt: skip
ip_blocks = _t(
    "ip_blocks", _id(), _c("tenant_id", Uuid), _c("cidr", CIDR), _c("reason"), _c("action_id", Uuid),
    _c("created_by"), _c("approved_by"), _ts("created_at"), Column("expires_at", TIMESTAMP(timezone=True)),
)  # fmt: skip
