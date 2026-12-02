import json
import logging
from pathlib import Path

from app import settings
from app.credential_store import SecretRedactionFilter, store
from app.db import fetchall, init_schema, wait_for_db

_ready = False
audit_log = logging.getLogger("nhi.audit")


def init_logging() -> None:
    audit_log.setLevel(logging.INFO)
    audit_log.propagate = False
    if audit_log.handlers:
        return
    settings.log_path.parent.mkdir(parents=True, exist_ok=True)
    file_handler = logging.FileHandler(settings.log_path, encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(message)s"))
    file_handler.addFilter(SecretRedactionFilter())
    audit_log.addHandler(file_handler)


def write_audit_line(payload: dict) -> None:
    audit_log.info("%s", json.dumps(payload, default=str))
    for handler in audit_log.handlers:
        handler.flush()


def ensure_fixture() -> None:
    path = settings.fixture_repo / "pipeline.py"
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(
            [
                "# Seeded leak for the demo secret scanner.",
                'API_KEY = "nhi_live_DEMO_LEAKED_KEY_DO_NOT_USE"',
                "",
            ]
        ),
        encoding="utf-8",
    )


def load_credentials() -> None:
    rows = fetchall("SELECT DISTINCT secret_ref FROM credentials ORDER BY secret_ref")
    store.ensure([row["secret_ref"] for row in rows])


def bootstrap() -> None:
    global _ready
    if _ready:
        return
    init_logging()
    wait_for_db()
    init_schema()
    load_credentials()
    ensure_fixture()
    from app.risks import run_risk_checks

    run_risk_checks()
    _ready = True


def reset_bootstrap_for_tests() -> None:
    global _ready
    _ready = False
