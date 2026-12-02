import re
from pathlib import Path

from fastapi import APIRouter

from app import settings
from app.db import db_conn, fetchall

router = APIRouter()

SECRET_PATTERN = re.compile(r"nhi_live_[A-Za-z0-9_]+")


def run_risk_checks() -> list[dict]:
    findings = [
        *_expired_but_active(),
        *_no_owner(),
        *_wildcard_permissions(),
        *_shared_credentials(),
        *_secrets_in_repo(settings.fixture_repo),
    ]
    with db_conn() as conn:
        conn.execute("DELETE FROM risk_findings")
        for finding in findings:
            conn.execute(
                """
                INSERT INTO risk_findings (identity_id, risk_type, severity, details)
                VALUES (%s, %s, %s, %s)
                """,
                (
                    finding["identity_id"],
                    finding["risk_type"],
                    finding["severity"],
                    finding["details"],
                ),
            )
    return findings


def _expired_but_active() -> list[dict]:
    rows = fetchall(
        """
        SELECT i.id
        FROM identities i
        WHERE i.status = 'active'
          AND EXISTS (SELECT 1 FROM credentials c WHERE c.identity_id = i.id)
          AND NOT EXISTS (
              SELECT 1 FROM credentials c
              WHERE c.identity_id = i.id
                AND c.expires_at > now()
          )
        """
    )
    return [
        _finding(row["id"], "EXPIRED_BUT_ACTIVE", "high", "active identity whose credentials are all expired")
        for row in rows
    ]


def _no_owner() -> list[dict]:
    rows = fetchall("SELECT id FROM identities WHERE owner IS NULL")
    return [
        _finding(row["id"], "NO_OWNER", "high", "identity has no owner")
        for row in rows
    ]


def _wildcard_permissions() -> list[dict]:
    rows = fetchall(
        """
        SELECT DISTINCT identity_id
        FROM permissions
        WHERE tool = '*' OR action = '*' OR resource_pattern = '*'
        """
    )
    return [
        _finding(row["identity_id"], "WILDCARD_PERMISSION", "critical", "permission uses a wildcard")
        for row in rows
    ]


def _shared_credentials() -> list[dict]:
    rows = fetchall(
        """
        SELECT identity_id, secret_ref
        FROM credentials
        WHERE secret_ref IN (
            SELECT secret_ref
            FROM credentials
            GROUP BY secret_ref
            HAVING COUNT(DISTINCT identity_id) > 1
        )
        ORDER BY secret_ref, identity_id
        """
    )
    if not rows:
        return []
    names = ", ".join(sorted({row["identity_id"] for row in rows}))
    ref = rows[0]["secret_ref"]
    return [
        _finding(
            row["identity_id"],
            "SHARED_CREDENTIAL",
            "high",
            f"{ref} is shared by {names}",
        )
        for row in rows
    ]


def _secrets_in_repo(root: Path) -> list[dict]:
    if not root.exists():
        return []
    findings = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for line_no, line in enumerate(text.splitlines(), start=1):
            if SECRET_PATTERN.search(line):
                relative = path.relative_to(root)
                findings.append(
                    _finding(
                        None,
                        "SECRET_IN_REPO",
                        "critical",
                        f"secret pattern in {relative}:{line_no}",
                    )
                )
    return findings


def _finding(identity_id: str | None, risk_type: str, severity: str, details: str) -> dict:
    return {
        "identity_id": identity_id,
        "risk_type": risk_type,
        "severity": severity,
        "details": details,
    }


def list_findings() -> list[dict]:
    return fetchall(
        """
        SELECT id, ts, identity_id, risk_type, severity, details
        FROM risk_findings
        ORDER BY id
        """
    )


@router.post("/api/risks/scan")
def scan_risks() -> dict:
    findings = run_risk_checks()
    return {"count": len(findings), "findings": findings}
