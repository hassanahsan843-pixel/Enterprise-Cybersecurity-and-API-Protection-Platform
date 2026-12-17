"""Which version of each policy applies now."""

from sqlalchemy import func, select

from app.tables import overrides, policies, versions

_running = overrides.c.ended_at.is_(None) & (overrides.c.expires_at > func.now())
IN_FORCE = (
    select(policies.c.id, policies.c.name, versions.c.definition)
    .select_from(policies)
    # An emergency override wins over the approved version until it expires.
    .outerjoin(overrides, (overrides.c.policy_id == policies.c.id) & _running)
    .join(versions, versions.c.id == func.coalesce(overrides.c.version_id, policies.c.active_version))
    .where(versions.c.enabled)
    .order_by(policies.c.id)
)
