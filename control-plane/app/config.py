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
    # Seals login cookies and stored refresh tokens.
    session_key: str = _secret("AEGIS_SESSION_KEY")
    public_url: str = os.environ["AEGIS_PUBLIC_URL"]
    # Browsers and containers reach the provider under different addresses. The
    # first is the issuer named in tokens; the second is used for our own calls.
    oidc_issuer: str = os.environ["AEGIS_OIDC_ISSUER"]
    oidc_internal: str = os.environ["AEGIS_OIDC_INTERNAL"]
    oidc_client: str = "aegis-console"
    oidc_client_secret: str = _secret("AEGIS_OIDC_CLIENT_SECRET")
    bootstrap_admin: str = os.environ.get("AEGIS_BOOTSTRAP_ADMIN", "").lower()
    # Backends must be configured by whoever runs the platform. Accepting any
    # address from a tenant would turn the gateway into an SSRF tool.
    upstreams: frozenset[str] = frozenset(filter(None, os.environ["AEGIS_UPSTREAMS"].split(",")))


settings = Settings()
