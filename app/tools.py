from typing import Annotated

from fastapi import APIRouter, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.security_api import _audit, authorize, decision_steps

router = APIRouter()

DEPLOYMENTS = [
    {"service": "billing-api", "status": "healthy", "version": "1.4.2"},
    {"service": "auth-worker", "status": "degraded", "version": "2.0.1"},
]
CUSTOMERS = [
    {"id": "c-100", "name": "Example Corp", "plan": "enterprise"},
]
DOCUMENTS = {
    "docs/public/readme.md": "Public deployment summary. Status is read from the deployments table.",
    "docs/internal/roadmap.md": "Internal roadmap. Not for agent-deploy-reader.",
}
_ticket_seq = 1000


class ResourceIn(BaseModel):
    resource: str


class AuthorizeIn(BaseModel):
    tool: str
    action: str
    resource: str


def parse_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def handle_tool_call(
    tool: str,
    action: str,
    resource: str,
    identity_id: str | None,
    token: str | None,
) -> dict:
    """Enforce on the tool side. A missing token never reaches the policy engine."""
    if not token:
        recorded = _audit(
            None, tool, action, resource, "DENY", "TOOL_REJECTS_UNVERIFIED_REQUEST"
        )
        return {
            "decision": "DENY",
            "reason_code": "TOOL_REJECTS_UNVERIFIED_REQUEST",
            "identity_id": None,
            "request_id": recorded["request_id"],
            "tool": tool,
            "action": action,
            "resource": resource,
            "checks": decision_steps("DENY_UNAUTHENTICATED"),
        }
    decision = authorize(identity_id, token, tool, action, resource)
    if decision["decision"] != "ALLOW":
        return decision
    decision["result"] = _execute(tool, action, resource)
    return decision


def _execute(tool: str, action: str, resource: str):
    if tool == "database" and action == "query":
        if resource == "deployments":
            return DEPLOYMENTS
        if resource == "customers":
            return CUSTOMERS
        return []
    if tool == "documents" and action == "read":
        return {"path": resource, "content": DOCUMENTS.get(resource, "")}
    if tool == "tickets" and action == "create":
        global _ticket_seq
        _ticket_seq += 1
        return {"project": resource, "ticket_id": f"{resource}-{_ticket_seq}"}
    return {"status": "completed"}


def _response(result: dict) -> JSONResponse:
    code = 200 if result["decision"] == "ALLOW" else 403
    return JSONResponse(result, status_code=code)


@router.post("/authorize")
def authorize_route(
    body: AuthorizeIn,
    authorization: Annotated[str | None, Header()] = None,
    x_nhi_identity: Annotated[str | None, Header()] = None,
) -> dict:
    return authorize(
        x_nhi_identity,
        parse_bearer(authorization),
        body.tool,
        body.action,
        body.resource,
    )


@router.post("/tools/{tool}/{action}")
def tool_route(
    tool: str,
    action: str,
    body: ResourceIn,
    authorization: Annotated[str | None, Header()] = None,
    x_nhi_identity: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    result = handle_tool_call(
        tool,
        action,
        body.resource,
        x_nhi_identity,
        parse_bearer(authorization),
    )
    return _response(result)
