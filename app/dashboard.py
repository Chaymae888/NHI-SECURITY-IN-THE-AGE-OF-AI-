from datetime import datetime
from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from app.db import fetchall
from app.risks import list_findings
from app.security_api import token_for_identity
from app.tools import handle_tool_call

router = APIRouter()
PAGE = Path(__file__).resolve().parent / "templates" / "index.html"


class InvokeIn(BaseModel):
    identity_id: str
    tool: str
    action: str
    resource: str


def _jsonable(value):
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    return value


def snapshot() -> dict:
    identities = fetchall(
        "SELECT id, purpose, owner, status FROM identities ORDER BY id"
    )
    permissions = fetchall(
        """
        SELECT identity_id, tool, action, resource_pattern
        FROM permissions
        ORDER BY id
        """
    )
    credentials = fetchall(
        """
        SELECT identity_id, type, secret_ref, expires_at, revoked_at,
               (expires_at <= now()) AS expired
        FROM credentials
        ORDER BY id
        """
    )
    audit = fetchall(
        """
        SELECT ts, request_id, identity_id, tool, action, resource, decision, reason_code
        FROM audit_events
        ORDER BY id DESC
        LIMIT 40
        """
    )
    by_identity: dict[str, dict] = {}
    for identity in identities:
        by_identity[identity["id"]] = {
            **identity,
            "permissions": [],
            "credentials": [],
        }
    for permission in permissions:
        by_identity[permission["identity_id"]]["permissions"].append(
            {
                "tool": permission["tool"],
                "action": permission["action"],
                "resource_pattern": permission["resource_pattern"],
            }
        )
    for credential in credentials:
        if credential["expired"]:
            state = "expired"
        elif credential["revoked_at"] is not None:
            state = "revoked"
        else:
            state = "valid"
        by_identity[credential["identity_id"]]["credentials"].append(
            {
                "type": credential["type"],
                "secret_ref": credential["secret_ref"],
                "expires_at": credential["expires_at"],
                "state": state,
            }
        )
    return _jsonable(
        {
            "identities": list(by_identity.values()),
            "audit": audit,
            "findings": list_findings(),
        }
    )


@router.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return HTMLResponse(PAGE.read_text(encoding="utf-8"))


@router.get("/api/state")
def state() -> dict:
    return snapshot()


@router.post("/api/invoke")
def invoke(body: InvokeIn) -> dict:
    token = token_for_identity(body.identity_id)
    return handle_tool_call(
        body.tool,
        body.action,
        body.resource,
        body.identity_id,
        token,
    )
