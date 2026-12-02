import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _path(name: str, default: Path) -> Path:
    raw = os.environ.get(name)
    return Path(raw) if raw else default


database_url = os.environ.get(
    "DATABASE_URL", "postgresql://nhi:nhi@localhost:5432/nhi"
)
credential_store_path = _path(
    "CREDENTIAL_STORE_PATH", ROOT / "secrets" / "credentials.json"
)
log_path = _path("LOG_PATH", ROOT / "secrets" / "app.log")
fixture_repo = _path("FIXTURE_REPO", ROOT / "fixtures" / "leaky-repo")
schema_path = _path("SCHEMA_PATH", ROOT / "schema.sql")
matrix_path = _path("DECISION_MATRIX_PATH", ROOT / "decision-matrix.csv")
ollama_url = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
ollama_model = os.environ.get("OLLAMA_MODEL", "")
api_base = os.environ.get("API_BASE", "http://127.0.0.1:8000")
