import time
from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

from app import settings


def wait_for_db(timeout: float = 60) -> None:
    deadline = time.time() + timeout
    last_error: Exception | None = None
    while time.time() < deadline:
        try:
            with psycopg.connect(settings.database_url) as conn:
                conn.execute("SELECT 1")
            return
        except psycopg.OperationalError as exc:
            last_error = exc
            time.sleep(1)
    raise RuntimeError(f"database not available: {last_error}")


@contextmanager
def db_conn() -> Iterator[psycopg.Connection]:
    conn = psycopg.connect(settings.database_url, row_factory=dict_row)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def fetchall(query: str, params: tuple = ()) -> list[dict]:
    with db_conn() as conn:
        return list(conn.execute(query, params).fetchall())


def fetchone(query: str, params: tuple = ()) -> dict | None:
    with db_conn() as conn:
        return conn.execute(query, params).fetchone()


def execute(query: str, params: tuple = ()) -> int:
    with db_conn() as conn:
        cur = conn.execute(query, params)
        return cur.rowcount


def _statements(sql: str) -> list[str]:
    kept: list[str] = []
    for line in sql.splitlines():
        if line.strip().startswith("--"):
            continue
        kept.append(line)
    return [part.strip() for part in "\n".join(kept).split(";") if part.strip()]


def init_schema() -> None:
    with db_conn() as conn:
        row = conn.execute(
            "SELECT to_regclass('public.identities') AS reg"
        ).fetchone()
        if row["reg"] is not None:
            return
        script = settings.schema_path.read_text(encoding="utf-8")
        for statement in _statements(script):
            conn.execute(statement)
