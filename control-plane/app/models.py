"""Request and policy formats."""

import ipaddress
import re
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, RootModel, field_validator, model_validator

METHODS = Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
Name = Annotated[str, Field(min_length=1, max_length=120)]
Role = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IssuerIn(Strict):
    issuer: Annotated[str, Field(pattern=r"^https?://[^\s]+$", max_length=500)]
    audience: Name
    jwks_url: Annotated[str, Field(pattern=r"^https?://[^\s]+$", max_length=500)]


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


class Bind(Strict):
    param: str | None = None
    body: str | None = None
    claim: Name

    @model_validator(mode="after")
    def exactly_one(self):
        if bool(self.param) == bool(self.body):
            raise ValueError("give exactly one of param or body")
        return self


class Authorization(Strict):
    type: Literal["authorization"]
    mode: Literal["enforce"] = "enforce"
    match: Match
    public: bool = False
    roles: list[Role] = []
    bind: list[Bind] = []

    @model_validator(mode="after")
    def meaningful(self):
        if self.public == bool(self.roles):
            raise ValueError("give either roles or public: true")
        if self.public and self.bind:
            raise ValueError("a public policy has no identity to bind")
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


class Definition(RootModel):
    root: Annotated[Authorization | RateLimit | Ip, Field(discriminator="type")]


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
