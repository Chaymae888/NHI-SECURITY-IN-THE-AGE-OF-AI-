import json
import logging
import os
from pathlib import Path

from app import settings


class CredentialStore:
    """Local stand-in for a vault. Plaintext tokens live only in this file."""

    def __init__(self, path: Path):
        self.path = path
        self._secrets: dict[str, str] = {}

    def load(self) -> None:
        if self.path.exists():
            self._secrets = json.loads(self.path.read_text(encoding="utf-8"))

    def ensure(self, secret_refs: list[str]) -> None:
        self.load()
        changed = False
        for ref in secret_refs:
            if ref not in self._secrets:
                self._secrets[ref] = "nhi_" + os.urandom(24).hex()
                changed = True
        if changed or not self.path.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps(self._secrets, indent=2) + "\n", encoding="utf-8"
            )
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def token_for_ref(self, secret_ref: str) -> str | None:
        return self._secrets.get(secret_ref)

    def ref_for_token(self, token: str) -> str | None:
        if not token:
            return None
        for ref, value in self._secrets.items():
            if _same_token(value, token):
                return ref
        return None

    def all_tokens(self) -> list[str]:
        return [value for value in self._secrets.values() if value]


def _same_token(stored: str, presented: str) -> bool:
    import hashlib
    import hmac

    left = hashlib.sha256(stored.encode()).digest()
    right = hashlib.sha256(presented.encode()).digest()
    return hmac.compare_digest(left, right)


store = CredentialStore(settings.credential_store_path)


class SecretRedactionFilter(logging.Filter):
    """Last line of defense so a token cannot land in the audit log."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        redacted = message
        for token in store.all_tokens():
            if token in redacted:
                redacted = redacted.replace(token, "[REDACTED]")
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True
