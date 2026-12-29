def require_admin(request, tenant_id: str) -> None:
    user = getattr(request, "user", None)
    if user is None or not user.is_admin or user.tenant_id != tenant_id:
        raise PermissionError("admin role for tenant required")
