from src.auth import require_admin
from src.db import fetch_tenant_events


def export_audit_log(request, tenant_id: str) -> dict:
    limit = min(int(request.args.get("limit", 100)), 500)
    events = fetch_tenant_events(tenant_id, limit=limit)
    return {"tenant_id": tenant_id, "events": events}
