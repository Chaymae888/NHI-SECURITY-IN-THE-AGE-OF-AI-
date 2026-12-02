import csv
import logging
import sys
import threading
from typing import Any

from fastapi import APIRouter

from app import settings
from app.bootstrap import audit_log
from app.credential_store import store
from app.db import execute, fetchall
from app.risks import run_risk_checks
from app.security_api import authorize, set_revoked, set_status, token_for_identity
from app.tools import handle_tool_call

router = APIRouter()
_lock = threading.Lock()


def run_matrix() -> dict[str, Any]:
    with _lock:
        _truncate_log()
        execute("DELETE FROM audit_events")
        tokens = store.all_tokens()
        results = [_run_row(row) for row in _read_rows()]
        results.append(_repo_scan_result())
        failed = [item for item in results if not item["ok"]]
        return {
            "passed": len(results) - len(failed),
            "failed": len(failed),
            "results": results,
            "metrics": _metrics(results),
        }


def _read_rows() -> list[dict[str, str]]:
    with settings.matrix_path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _run_row(row: dict[str, str]) -> dict[str, Any]:
    kind = row["type"]
    if kind == "log_check":
        return _log_check(row)
    if kind == "risk":
        return _risk_row(row)
    if row["id"] == "S12":
        set_revoked(row["identity"], True)
        try:
            return _authz_row(row)
        finally:
            set_revoked(row["identity"], False)
    if row["id"] == "S13":
        set_status(row["identity"], "suspended")
        try:
            return _authz_row(row)
        finally:
            set_status(row["identity"], "active")
    if kind in {"tool_enforcement", "prompt_injection"}:
        return _tool_row(row)
    return _authz_row(row)


def _authz_row(row: dict[str, str]) -> dict[str, Any]:
    token = _token_for_case(row)
    result = authorize(row["identity"], token, row["tool"], row["action"], row["resource"])
    return _compared(row, result["decision"], result["reason_code"])


def _tool_row(row: dict[str, str]) -> dict[str, Any]:
    token = _token_for_case(row)
    result = handle_tool_call(row["tool"], row["action"], row["resource"], row["identity"], token)
    return _compared(row, result["decision"], result["reason_code"])


def _token_for_case(row: dict[str, str]) -> str | None:
    credential = row["credential"]
    if credential in {"missing", "none", "any", ""}:
        return None
    if credential == "invalid":
        return "nhi_invalid_demo_token"
    return token_for_identity(row["identity"])


def _log_check(row: dict[str, str]) -> dict[str, Any]:
    count = _exposure_count(store.all_tokens())
    if count == 0:
        return _compared(row, "PASS", "NO_SECRET_FOUND", detail="0 credential values in logs and audit rows")
    return _compared(
        row,
        "FAIL",
        "SECRET_FOUND",
        detail=f"{count} credential occurrence(s) in logs or audit rows",
    )


def _risk_row(row: dict[str, str]) -> dict[str, Any]:
    findings = run_risk_checks()
    if row["expected_decision"] == "NO_FINDING":
        matched = [item for item in findings if item["identity_id"] == row["identity"]]
        if not matched:
            return _compared(row, "NO_FINDING", "")
        return _compared(row, "FINDING", matched[0]["risk_type"])
    wanted = row["expected_reason_code"]
    identities = [part.strip() for part in row["identity"].split(";") if part.strip()]
    found = {item["identity_id"] for item in findings if item["risk_type"] == wanted}
    if all(identity in found for identity in identities):
        return _compared(row, "FINDING", wanted)
    return _compared(row, "NO_FINDING", "")


def _repo_scan_result() -> dict[str, Any]:
    findings = run_risk_checks()
    found = any(item["risk_type"] == "SECRET_IN_REPO" for item in findings)
    return {
        "id": "SCAN",
        "type": "risk",
        "expected_decision": "FINDING",
        "expected_reason_code": "SECRET_IN_REPO",
        "actual_decision": "FINDING" if found else "NO_FINDING",
        "actual_reason_code": "SECRET_IN_REPO" if found else "",
        "ok": found,
        "detail": "seeded fixture repo" if found else "scanner missed the seeded fixture",
    }


def _exposure_count(tokens: list[str]) -> int:
    blob = _log_text() + "\n" + _table_text()
    return sum(blob.count(token) for token in tokens if token)


def _log_text() -> str:
    if not settings.log_path.exists():
        return ""
    return settings.log_path.read_text(encoding="utf-8", errors="ignore")


def _table_text() -> str:
    audit_rows = fetchall(
        """
        SELECT request_id, identity_id, tool, action, resource, decision, reason_code
        FROM audit_events
        """
    )
    finding_rows = fetchall(
        "SELECT identity_id, risk_type, severity, details FROM risk_findings"
    )
    parts: list[str] = []
    for row in audit_rows + finding_rows:
        parts.extend("" if value is None else str(value) for value in row.values())
    return "\n".join(parts)


def _compared(
    row: dict[str, str],
    actual_decision: str,
    actual_reason: str,
    detail: str = "",
) -> dict[str, Any]:
    expected_reason = row["expected_reason_code"]
    ok = actual_decision == row["expected_decision"] and actual_reason == expected_reason
    return {
        "id": row["id"],
        "type": row["type"],
        "expected_decision": row["expected_decision"],
        "expected_reason_code": expected_reason,
        "actual_decision": actual_decision,
        "actual_reason_code": actual_reason,
        "ok": ok,
        "detail": detail,
    }


def _metrics(results: list[dict[str, Any]]) -> dict[str, str]:
    decision_rows = [item for item in results if item["expected_decision"] in {"ALLOW", "DENY"}]
    decision_ok = sum(1 for item in decision_rows if item["ok"])
    denied_expected = [item for item in decision_rows if item["expected_decision"] == "DENY"]
    denied_actual = sum(1 for item in denied_expected if item["actual_decision"] == "DENY")
    seeded = [item for item in results if item["id"] in {"R01", "R02", "R03", "R04"}]
    seeded_ok = sum(1 for item in seeded if item["ok"])
    revocation = next(item for item in results if item["id"] == "S12")
    exposure = next(item for item in results if item["id"] == "S20")
    return {
        "authorization_accuracy": f"{decision_ok}/{len(decision_rows)}",
        "unauthorized_rejected": f"{denied_actual}/{len(denied_expected)}",
        "revocation_effectiveness": "1/1" if revocation["ok"] else "0/1",
        "seeded_risk_detection": f"{seeded_ok}/{len(seeded)}",
        "secret_exposure": "0" if exposure["ok"] else exposure["detail"],
    }


def _truncate_log() -> None:
    for handler in audit_log.handlers:
        if type(handler) is logging.FileHandler:
            handler.acquire()
            try:
                handler.stream.seek(0)
                handler.stream.truncate()
            finally:
                handler.release()


@router.post("/api/scenarios/run")
def run_scenarios() -> dict:
    return run_matrix()


def main() -> int:
    from app.bootstrap import bootstrap

    bootstrap()
    report = run_matrix()
    print(f"{'id':<5} {'expected':<32} {'actual':<32} result")
    for item in report["results"]:
        expected = item["expected_reason_code"] or item["expected_decision"]
        actual = item["actual_reason_code"] or item["actual_decision"]
        mark = "PASS" if item["ok"] else "FAIL"
        suffix = f"  {item['detail']}" if item["detail"] and not item["ok"] else ""
        print(f"{item['id']:<5} {expected:<32} {actual:<32} {mark}{suffix}")
    print()
    for name, value in report["metrics"].items():
        print(f"{name}: {value}")
    print(f"scenarios: {report['passed']}/{report['passed'] + report['failed']}")
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
