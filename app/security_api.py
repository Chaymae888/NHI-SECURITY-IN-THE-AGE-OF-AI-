import uuid

from fastapi import APIRouter, HTTPException

from app.bootstrap import write_audit_line
from app.credential_store import store
from app.db import execute, fetchall, fetchone

router = APIRouter()

ACTIVE = "active"


def resource_allowed(pattern: str, resource: str) -> bool:
    if not resource or ".." in resource.split("/"):
        return False
    if pattern == "*":
        return True
    if pattern.endswith("/*"):
        return resource.startswith(pattern[:-1])
    return pattern == resource


def _audit(identity_id: str | None, tool: str, action: str, resource: str, decision: str, reason: str) -> dict:
    request_id = uuid.uuid4().hex
    stored_identity = None if reason in {"DENY_UNAUTHENTICATED", "TOOL_REJECTS_UNVERIFIED_REQUEST"} else identity_id
    execute(
        """
        INSERT INTO audit_events
            (request_id, identity_id, tool, action, resource, decision, reason_code)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (request_id, stored_identity, tool, action, resource, decision, reason),
    )
    payload = {
        "request_id": request_id,
        "identity_id": stored_identity,
        "tool": tool,
        "action": action,
        "resource": resource,
        "decision": decision,
        "reason_code": reason,
    }
    write_audit_line(payload)
    return payload


CHECK_ORDER = (
    ("DENY_UNAUTHENTICATED", "Credential known"),
    ("DENY_EXPIRED", "Not expired"),
    ("DENY_REVOKED", "Not revoked"),
    ("DENY_IDENTITY_INACTIVE", "Identity active"),
    ("DENY_TOOL_NOT_ALLOWED", "Tool allowed"),
    ("DENY_ACTION_NOT_ALLOWED", "Action allowed"),
    ("DENY_RESOURCE_OUT_OF_SCOPE", "Resource in scope"),
)


def decision_steps(stop_reason: str | None) -> list[dict]:
    """Show each check in order. Later checks stay skipped after the first failure."""
    failed = stop_reason not in {None, "ALLOW"}
    steps = []
    seen_failure = False
    for reason, label in CHECK_ORDER:
        if seen_failure:
            status = "skipped"
        elif failed and stop_reason == reason:
            status = "failed"
            seen_failure = True
        else:
            status = "passed"
        steps.append({"label": label, "status": status})
    return steps


def authorize(identity_id: str | None, token: str | None, tool: str, action: str, resource: str) -> dict:
    decision, reason, resolved_id = _decide(identity_id, token, tool, action, resource)
    recorded = _audit(resolved_id, tool, action, resource, decision, reason)
    return {
        "decision": decision,
        "reason_code": reason,
        "identity_id": recorded["identity_id"],
        "request_id": recorded["request_id"],
        "tool": tool,
        "action": action,
        "resource": resource,
        "checks": decision_steps(None if reason == "ALLOW" else reason),
    }


def _decide(identity_id: str | None, token: str | None, tool: str, action: str, resource: str):
    if not token:
        return "DENY", "DENY_UNAUTHENTICATED", identity_id

    secret_ref = store.ref_for_token(token)
    if secret_ref is None:
        return "DENY", "DENY_UNAUTHENTICATED", identity_id

    rows = fetchall(
        """
        SELECT identity_id, secret_ref,
               (expires_at <= now()) AS expired,
               (revoked_at IS NOT NULL) AS revoked
        FROM credentials
        WHERE secret_ref = %s
        """,
        (secret_ref,),
    )
    if identity_id:
        rows = [row for row in rows if row["identity_id"] == identity_id]
    elif len(rows) != 1:
        return "DENY", "DENY_UNAUTHENTICATED", identity_id

    if not rows:
        return "DENY", "DENY_UNAUTHENTICATED", identity_id

    credential = rows[0]
    resolved_id = credential["identity_id"]
    if credential["expired"]:
        return "DENY", "DENY_EXPIRED", resolved_id
    if credential["revoked"]:
        return "DENY", "DENY_REVOKED", resolved_id

    identity = fetchone(
        "SELECT id, status FROM identities WHERE id = %s",
        (resolved_id,),
    )
    if identity is None or identity["status"] != ACTIVE:
        return "DENY", "DENY_IDENTITY_INACTIVE", resolved_id

    permissions = fetchall(
        """
        SELECT tool, action, resource_pattern
        FROM permissions
        WHERE identity_id = %s
        """,
        (resolved_id,),
    )
    tool_matched = [item for item in permissions if item["tool"] in {tool, "*"}]
    if not tool_matched:
        return "DENY", "DENY_TOOL_NOT_ALLOWED", resolved_id
    action_matched = [item for item in tool_matched if item["action"] in {action, "*"}]
    if not action_matched:
        return "DENY", "DENY_ACTION_NOT_ALLOWED", resolved_id
    if not any(resource_allowed(item["resource_pattern"], resource) for item in action_matched):
        return "DENY", "DENY_RESOURCE_OUT_OF_SCOPE", resolved_id
    return "ALLOW", "ALLOW", resolved_id


def token_for_identity(identity_id: str) -> str | None:
    row = fetchone(
        """
        SELECT secret_ref
        FROM credentials
        WHERE identity_id = %s
        ORDER BY id
        LIMIT 1
        """,
        (identity_id,),
    )
    if row is None:
        return None
    return store.token_for_ref(row["secret_ref"])


def set_revoked(identity_id: str, revoked: bool) -> bool:
    if revoked:
        query = """
            UPDATE credentials
            SET revoked_at = now()
            WHERE identity_id = %s AND revoked_at IS NULL
        """
    else:
        query = "UPDATE credentials SET revoked_at = NULL WHERE identity_id = %s"
    return execute(query, (identity_id,)) > 0 or _identity_exists(identity_id)


def set_status(identity_id: str, status: str) -> bool:
    if status not in {"active", "suspended", "revoked"}:
        raise ValueError(status)
    return execute(
        "UPDATE identities SET status = %s WHERE id = %s",
        (status, identity_id),
    ) > 0


def _identity_exists(identity_id: str) -> bool:
    return fetchone("SELECT id FROM identities WHERE id = %s", (identity_id,)) is not None


def _require_identity(identity_id: str) -> None:
    if not _identity_exists(identity_id):
        raise HTTPException(status_code=404, detail="identity not found")


@router.post("/api/identities/{identity_id}/revoke")
def revoke_identity(identity_id: str) -> dict:
    _require_identity(identity_id)
    set_revoked(identity_id, True)
    return {"identity_id": identity_id, "credential": "revoked"}


@router.post("/api/identities/{identity_id}/restore")
def restore_identity(identity_id: str) -> dict:
    _require_identity(identity_id)
    set_revoked(identity_id, False)
    return {"identity_id": identity_id, "credential": "restored"}


@router.post("/api/identities/{identity_id}/suspend")
def suspend_identity(identity_id: str) -> dict:
    _require_identity(identity_id)
    set_status(identity_id, "suspended")
    return {"identity_id": identity_id, "status": "suspended"}


@router.post("/api/identities/{identity_id}/activate")
def activate_identity(identity_id: str) -> dict:
    _require_identity(identity_id)
    set_status(identity_id, "active")
    return {"identity_id": identity_id, "status": "active"}
