import os
from dataclasses import dataclass


def _secret(name: str) -> str:
    value = os.environ[name]
    if len(value) < 32:
        raise RuntimeError(f"{name} must be at least 32 characters")
    return value


@dataclass(frozen=True)
class Settings:
    app_url: str = os.environ["AEGIS_APP_URL"]
    platform_url: str = os.environ["AEGIS_PLATFORM_URL"]
    key_pepper: str = _secret("AEGIS_KEY_PEPPER")
    # Signs policy bundles. Gateways hold only the public half.
    bundle_signing_key: str = _secret("AEGIS_BUNDLE_SIGNING_KEY")
    gateway_token: str = _secret("AEGIS_GATEWAY_TOKEN")
    issuer: str = os.environ["AEGIS_OPERATOR_ISSUER"]
    jwks_url: str = os.environ["AEGIS_OPERATOR_JWKS_URL"]
    audience: str = "aegis"
    # Backends must be configured by whoever runs the platform. Accepting any
    # address from a tenant would turn the gateway into an SSRF tool.
    upstreams: frozenset[str] = frozenset(filter(None, os.environ["AEGIS_UPSTREAMS"].split(",")))


settings = Settings()
