"""Request and policy formats."""

import ipaddress
import json
import re
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    Base64Bytes,
    BaseModel,
    ConfigDict,
    Field,
    RootModel,
    field_validator,
    model_validator,
)

from app.catalogue import TESTS

METHODS = Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
Name = Annotated[str, Field(min_length=1, max_length=120)]
Role = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IssuerIn(Strict):
    issuer: Annotated[str, Field(pattern=r"^https?://[^\s]+$", max_length=500)]
    audience: Name
    # HTTPS only: whoever could alter the answer would decide which tokens are genuine.
    jwks_url: Annotated[str, Field(pattern=r"^https://[^\s]+$", max_length=500)]


class TenantIn(Strict):
    slug: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")]
    name: Name
    hosts: list[Annotated[str, Field(pattern=r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")]] = Field(
        min_length=1, max_length=20
    )
    issuers: list[IssuerIn] = Field(min_length=1, max_length=5)


class ApiIn(Strict):
    name: Name
    upstream: Annotated[str, Field(max_length=63)]
    owner_team: Name | None = None
    environment: Literal["development", "staging", "production"] = "development"
    classification: Literal["public", "internal", "confidential"] = "internal"


class CredentialIn(Strict):
    name: Name
    roles: list[Role] = Field(min_length=1, max_length=20)
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def aware(cls, v: datetime | None) -> datetime | None:
        if v and v.tzinfo is None:
            raise ValueError("expires_at needs a time zone")
        return v


class Match(Strict):
    path: Annotated[str, Field(pattern=r"^/[^\s?#]*$", max_length=500)]
    methods: list[METHODS] = []

    @field_validator("path")
    @classmethod
    def wildcard_last(cls, v: str) -> str:
        if "*" in v and not re.fullmatch(r"(/[^*]*)?/\*", v):
            raise ValueError("a wildcard is only allowed as a final /*")
        return v


class Condition(Strict):
    """An attribute of the caller, taken from the verified token."""

    claim: Name
    one_of: list[Annotated[str, Field(min_length=1, max_length=200)]] | None = Field(
        None, min_length=1, max_length=100
    )
    at_least: int | None = None

    @model_validator(mode="after")
    def exactly_one(self):
        if (self.one_of is None) == (self.at_least is None):
            raise ValueError("give exactly one of one_of or at_least")
        return self


class Bind(Strict):
    """Ties an object to the caller. The object is named by a path parameter, a
    body property, or a property of the reply (GET only). With `owner_of`, the
    backend is asked who owns the object, and that owner must be the claim."""

    param: Name | None = None
    body: Name | None = None
    response: Name | None = None
    claim: Name
    owner_of: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,62}$")] | None = None

    @model_validator(mode="after")
    def exactly_one(self):
        if sum(v is not None for v in (self.param, self.body, self.response)) != 1:
            raise ValueError("give exactly one of param, body or response")
        if self.owner_of and self.response:
            raise ValueError("owner_of needs param or body")
        return self


class Authorization(Strict):
    type: Literal["authorization"]
    mode: Literal["enforce"] = "enforce"
    match: Match
    public: bool = False
    roles: list[Role] = []
    when: list[Condition] = Field([], max_length=20)
    bind: list[Bind] = Field([], max_length=20)

    @model_validator(mode="after")
    def meaningful(self):
        if self.public == bool(self.roles):
            raise ValueError("give either roles or public: true")
        if self.public and (self.bind or self.when):
            raise ValueError("a public policy has no identity to check")
        return self


class RateLimit(Strict):
    type: Literal["rate_limit"]
    mode: Literal["enforce", "monitor"] = "enforce"
    match: Match
    requests: int = Field(ge=1, le=1_000_000)
    window_seconds: int = Field(ge=1, le=86_400)
    by: Literal["identity", "ip"] = "identity"


class Ip(Strict):
    type: Literal["ip"]
    mode: Literal["enforce", "monitor"] = "enforce"
    match: Match
    effect: Literal["deny", "allow_only"]
    cidrs: list[str] = Field(min_length=1, max_length=1000)

    @field_validator("cidrs")
    @classmethod
    def networks(cls, v: list[str]) -> list[str]:
        return [str(ipaddress.ip_network(c)) for c in v]


class ResponseFields(Strict):
    """Hides properties of JSON replies, at any depth."""

    type: Literal["response"]
    mode: Literal["enforce", "monitor"] = "enforce"
    match: Match
    fields: list[Name] = Field(min_length=1, max_length=100)
    action: Literal["mask", "remove"] = "mask"
    unless_roles: list[Role] = []


class Risk(Strict):
    """Acts on the caller's risk score. A challenge asks users for a new, strong
    login; API keys are refused, because they cannot log in. Watches by default,
    because thresholds need real traffic to be chosen well."""

    type: Literal["risk"]
    mode: Literal["enforce", "monitor"] = "monitor"
    match: Match
    # From 50, so that weak signals alone never stop anyone.
    challenge_at: Annotated[int, Field(ge=50, le=100)] | None = None
    block_at: Annotated[int, Field(ge=50, le=100)] | None = None
    # Values of the token's acr claim that count as strong.
    acr_values: list[Annotated[str, Field(pattern=r"^[A-Za-z0-9:._/-]{1,200}$")]] = Field([], max_length=5)

    @model_validator(mode="after")
    def meaningful(self):
        if self.challenge_at is None and self.block_at is None:
            raise ValueError("give challenge_at, block_at or both")
        if (self.challenge_at is None) == bool(self.acr_values):
            raise ValueError("challenge_at and acr_values belong together")
        if self.challenge_at and self.block_at and self.challenge_at >= self.block_at:
            raise ValueError("challenge_at must be below block_at")
        return self


class FlowLimit(Strict):
    body: Name
    limit: Annotated[float, Field(gt=0, le=1e15, allow_inf_nan=False)]


class Flow(Strict):
    """Limits a business process per caller, over `window_seconds`: how many
    different values a body property may take, how much it may add up to, or which
    request must have succeeded before."""

    type: Literal["flow"]
    mode: Literal["enforce", "monitor"] = "enforce"
    match: Match
    window_seconds: int = Field(ge=1, le=604_800)
    distinct: FlowLimit | None = None
    total: FlowLimit | None = None
    after: Match | None = None

    @model_validator(mode="after")
    def exactly_one(self):
        if sum(v is not None for v in (self.distinct, self.total, self.after)) != 1:
            raise ValueError("give exactly one of distinct, total or after")
        if self.distinct and self.distinct.limit > 1000:
            raise ValueError("at most 1000 different values can be counted")
        return self


class Destination(Strict):
    # A name, never an address: the last part cannot be a number.
    host: Annotated[
        str,
        Field(max_length=253, pattern=r"^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,62}$"),
    ]
    ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field([443], min_length=1, max_length=10)


class Egress(Strict):
    """Which outside servers these backends may connect to. Everything else is
    refused, and internal addresses always are."""

    type: Literal["egress"]
    mode: Literal["enforce", "monitor"] = "enforce"
    upstreams: list[Annotated[str, Field(min_length=1, max_length=63)]] = Field(min_length=1, max_length=20)
    destinations: list[Destination] = Field(min_length=1, max_length=200)


class Firewall(Strict):
    """Runs the OWASP Core Rule Set over allowed requests. It can only watch."""

    type: Literal["waf"]
    mode: Literal["monitor"] = "monitor"
    match: Match


class Definition(RootModel):
    root: Annotated[
        Authorization | RateLimit | Ip | ResponseFields | Risk | Flow | Egress | Firewall,
        Field(discriminator="type"),
    ]


Reason = Annotated[str, Field(min_length=3, max_length=500)]


class VersionIn(Strict):
    definition: Definition
    enabled: bool = True
    reason: Reason


class PolicyIn(Strict):
    name: Name
    definition: Definition
    reason: Reason


class RollbackIn(Strict):
    to_version: int = Field(ge=1)
    reason: Reason


class DecisionIn(Strict):
    content_hash: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    comment: Annotated[str, Field(max_length=500)] = ""


class RevocationIn(Strict):
    kind: Literal["token", "session", "subject"]
    value: Annotated[str, Field(min_length=1, max_length=256)]
    reason: Reason


class OverrideIn(Strict):
    minutes: int = Field(ge=5, le=240)
    reason: Annotated[str, Field(min_length=10, max_length=500)]


Email = Annotated[str, Field(pattern=r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", max_length=254)]


class AnalystIn(Strict):
    email: Email


class MemberIn(Strict):
    email: Email
    role: Literal["super_admin", "security_admin", "security_analyst"]
    tenant_id: UUID | None = None

    @model_validator(mode="after")
    def tenant_matches_role(self):
        if (self.role == "super_admin") != (self.tenant_id is None):
            raise ValueError("every role except super_admin belongs to a tenant")
        return self


class UpstreamIn(Strict):
    tenant_id: UUID
    name: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")]
    host: Annotated[str, Field(pattern=r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")]
    port: int = Field(ge=1, le=65535)


class RuleSettingIn(Strict):
    enabled: bool = True
    # None uses the rule's own value.
    threshold: Annotated[int, Field(ge=1, le=100_000)] | None = None
    reason: Reason


class SuppressionIn(Strict):
    rule: Name
    entity_kind: Literal["user", "api_key", "ip", "endpoint", "backend"]
    entity_id: Annotated[str, Field(min_length=1, max_length=1100, pattern=r"^[^\x00]+$")]
    hours: Annotated[int, Field(ge=1, le=720)]
    reason: Annotated[str, Field(min_length=10, max_length=500)]


class DiscoveryIn(Strict):
    # Zero ends it. Never open-ended, because it sends requests to the backend.
    days: int = Field(ge=0, le=30)


class ScanResult(Strict):
    tenant_id: UUID
    id: UUID
    state: Literal["exists", "absent", "unclear", "unreachable"]
    allow: list[Annotated[str, Field(pattern=r"^[A-Z]{1,20}$")]] = Field([], max_length=20)


class TargetIn(Strict):
    upstream: Annotated[str, Field(max_length=63)]


class SwitchIn(Strict):
    enabled: bool


class ScanIdentity(Strict):
    """A test account. `objects` are values that belong to it, by parameter name."""

    headers: dict[
        Literal["authorization", "x-api-key", "cookie"],
        Annotated[str, Field(max_length=8000, pattern=r"^[\x20-\x7e]+$")],
    ] = Field(min_length=1)
    roles: list[Role] = Field([], max_length=20)
    objects: dict[Name, Annotated[str, Field(pattern=r"^[A-Za-z0-9._~@:-]{1,200}$")] | int] = Field(
        {}, max_length=50
    )


class ScanIn(Strict):
    api_id: UUID
    tool: Literal["aegis", "zap"] = "aegis"
    route: Literal["direct", "gateway"] = "direct"
    # Without this, only GET requests are sent.
    allow_writes: bool = False
    max_requests: int = Field(1000, ge=1, le=5000)
    # user_a is the attacker, user_b the victim. The outsider belongs to another tenant.
    identities: dict[Literal["user_a", "user_b", "admin", "outsider"], ScanIdentity]

    @model_validator(mode="after")
    def someone_to_test_with(self):
        if "user_a" not in self.identities:
            raise ValueError("user_a is needed for every test")
        return self


def _known_test(name: str) -> str:
    if name not in TESTS:
        raise ValueError("unknown test")
    return name


# The scanner talks to strange systems, so its reports are checked strictly.
ReportedPath = Annotated[str, Field(pattern=r"^/[A-Za-z0-9._~{}/@:-]{0,299}$")]
Verb = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
TestName = Annotated[str, AfterValidator(_known_test)]


class ScanProgress(Strict):
    tenant_id: UUID
    requests: int = Field(ge=0, le=100_000)
    proven: bool = False


class Evidence(Strict):
    identity: Literal["anonymous", "user_a", "user_b", "admin", "outsider", "forged"] | None = None
    statuses: list[Annotated[int, Field(ge=100, le=599)]] = Field([], max_length=10)
    fields: list[Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")]] = Field([], max_length=20)


class ZapDetail(Strict):
    title: Annotated[str, Field(pattern=r"^[A-Za-z0-9 ,.()/&:_-]{1,120}$")]
    severity: Literal["HIGH", "MEDIUM", "LOW", "INFO"]
    cwe: Annotated[int, Field(ge=1, le=99_999)] | None


class FindingIn(Strict):
    test: TestName | Annotated[str, Field(pattern=r"^zap-[0-9]{1,9}$")]
    method: Verb
    path: ReportedPath
    confirmed: bool
    evidence: Evidence
    detail: ZapDetail | None = None

    @model_validator(mode="after")
    def only_zap_describes_itself(self):
        if (self.detail is not None) != self.test.startswith("zap-"):
            raise ValueError("a detail belongs to findings of ZAP, and only to those")
        return self


class IssueDecisionIn(Strict):
    decision: Literal["accepted", "false_positive"]
    reason: Annotated[str, Field(min_length=10, max_length=1000)]
    days: int = Field(ge=1, le=365)


class CoverageIn(Strict):
    test: TestName | Literal["business_logic", "third_parties"]
    method: Verb
    path: ReportedPath
    outcome: Literal["found", "passed", "not_tested"]
    reason: (
        Literal[
            "WRITES_NOT_PERMITTED", "NO_TEST_VALUE", "NO_SUCH_IDENTITY", "VALID_REQUEST_REFUSED", "RATE_LIMITED",
            "LIMIT_TOO_HIGH_TO_TEST", "NO_ROLES_KNOWN", "NOT_APPLICABLE", "NEEDS_A_PERSON", "UNREACHABLE",
            "BUDGET_SPENT", "UNCLEAR",
        ]
        | None
    ) = None  # fmt: skip


class ScanFinish(Strict):
    tenant_id: UUID
    state: Literal["done", "failed"]
    reason: (
        Literal[
            "BUDGET_SPENT",
            "NOT_PROVEN",
            "TARGET_REFUSED",
            "UNREACHABLE",
            "LOST_CONTACT",
            "SCANNER_ERROR",
            "ZAP_UNAVAILABLE",
            "ZAP_FAILED",
        ]
        | None
    ) = None
    requests: int = Field(ge=0, le=100_000)
    findings: list[FindingIn] = Field([], max_length=2000)
    coverage: list[CoverageIn] = Field([], max_length=10_000)


class RiskResetIn(Strict):
    entity_kind: Literal["user", "api_key", "ip", "backend"]
    entity_id: Annotated[str, Field(min_length=1, max_length=256, pattern=r"^[^\x00]+$")]
    reason: Annotated[str, Field(min_length=10, max_length=500)]


class AlertUpdate(Strict):
    status: Literal["open", "acknowledged", "closed"]
    resolution: Literal["true_positive", "false_positive", "harmless"] | None = None
    comment: Annotated[str, Field(max_length=2000)] | None = None

    @model_validator(mode="after")
    def closed_needs_a_result(self):
        if (self.status == "closed") != (self.resolution is not None):
            raise ValueError("a resolution belongs to a closed alert, and only to that")
        return self


# The inputs a model may ask for: the features the gateway computes (features.V2).
FEATURES = (
    "request_frequency", "failed_auth_ratio", "unique_endpoints", "avg_request_size", "unique_ips",
    "denied_ratio", "mean_interval", "unusual_hour", "status_entropy", "distinct_user_agents",
    "schema_violation_ratio", "distinct_object_ids", "id_sequentiality", "interval_cv",
)  # fmt: skip
MODEL_BYTES = 16 * 1024 * 1024


class ModelIn(Strict):
    """A registry entry written by training, with the ONNX file itself."""

    name: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
    version: int = Field(ge=1)
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    content: Annotated[Base64Bytes, Field(min_length=1, max_length=MODEL_BYTES)]
    output: Literal["probabilities", "decision_function"]
    entity_kind: Literal["user", "api_key", "ip"] | None = None
    inputs: Annotated[list[Literal[*FEATURES]], Field(min_length=1, max_length=64)]
    preprocessing: Literal["log1p"]
    classes: (
        Annotated[list[Annotated[str, Field(pattern=r"^[a-z_]{1,40}$")]], Field(max_length=20)] | None
    ) = None
    threshold: float = Field(allow_inf_nan=False)
    dataset: Annotated[str, Field(pattern=r"^[0-9a-f]{6,64}$")]
    code_commit: Annotated[str, Field(pattern=r"^([0-9a-f]{7,40}|unknown|dev|test)$")]
    metrics: dict = Field(default_factory=dict)
    reference: dict = Field(default_factory=dict)

    @model_validator(mode="after")
    def consistent(self):
        if self.output == "probabilities" and (not self.classes or "normal" not in self.classes):
            raise ValueError("a classifier must name its classes, one of them normal")
        if len(set(self.inputs)) != len(self.inputs):
            raise ValueError("an input is listed twice")
        if len(json.dumps(self.metrics)) + len(json.dumps(self.reference)) > 200_000:
            raise ValueError("metrics and reference are too large")
        return self


class ModelStateIn(Strict):
    state: Literal["shadow", "active", "retired"]
    reason: Annotated[str, Field(min_length=10, max_length=1000)]


SEVERITY = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
INCIDENT_STATUS = Literal["open", "investigating", "contained", "resolved", "closed"]
RESOLUTION = Literal["true_positive", "false_positive", "harmless"]


class IncidentIn(Strict):
    title: Annotated[str, Field(min_length=3, max_length=200)]
    severity: SEVERITY
    summary: Annotated[str, Field(max_length=5000)] = ""
    alert_ids: list[UUID] = Field(default=[], max_length=50)


class IncidentUpdate(Strict):
    title: Annotated[str, Field(min_length=3, max_length=200)] | None = None
    severity: SEVERITY | None = None
    status: INCIDENT_STATUS | None = None
    summary: Annotated[str, Field(max_length=5000)] | None = None
    assignee: Annotated[str, Field(max_length=200)] | None = None
    resolution: RESOLUTION | None = None
    comment: Annotated[str, Field(max_length=2000)] = ""

    @model_validator(mode="after")
    def closed_needs_a_result(self):
        if self.status == "closed" and not self.resolution:
            raise ValueError("closing needs a resolution")
        return self


class LinkIn(Strict):
    alert_id: UUID


class EvidenceIn(Strict):
    """A note, or a copy of an event, kept with the incident however long the event is kept."""

    kind: Literal["note", "event"]
    note: Annotated[str, Field(min_length=1, max_length=10000)] | None = None
    event_id: UUID | None = None

    @model_validator(mode="after")
    def one_of(self):
        if (self.kind == "note") != (self.note is not None) or (self.kind == "event") != (
            self.event_id is not None
        ):
            raise ValueError("a note needs `note`, an event needs `event_id`")
        return self


class ResponseIn(Strict):
    kind: Literal["block_ip", "revoke_subject", "revoke_session", "revoke_token", "revoke_credential"]
    target: Annotated[str, Field(min_length=1, max_length=256)]
    minutes: int | None = Field(default=None, ge=5, le=10080)
    reason: Annotated[str, Field(min_length=10, max_length=500)]

    @model_validator(mode="after")
    def target_fits(self):
        if (self.kind == "block_ip") != (self.minutes is not None):
            raise ValueError("a block needs `minutes`, and only a block has them")
        if self.kind == "block_ip":
            network = ipaddress.ip_network(self.target, strict=False)
            # One address or a small network: a block of a whole provider is a policy, not a response.
            if network.prefixlen < (24 if network.version == 4 else 64):
                raise ValueError("at most a /24 (IPv4) or /64 (IPv6)")
            if network.is_unspecified or network.is_loopback or network.is_multicast:
                raise ValueError("not a client network")
            self.target = str(network)
        if self.kind == "revoke_credential":
            self.target = str(UUID(self.target))
        return self


class DecisionComment(Strict):
    comment: Annotated[str, Field(max_length=500)] = ""
