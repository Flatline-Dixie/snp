"""Loading and validation for expiring authorized-host scope files."""

from dataclasses import dataclass
from datetime import date, datetime, timezone
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit

from .url_validation import URLValidationError, normalize_host


@dataclass(frozen=True)
class AuthorizedScope:
    """Exact authorized host names and the date through which they are valid."""

    targets: frozenset[str]
    expires: str

    def includes(self, host: str) -> bool:
        """Return whether *host* is an explicitly listed target."""
        try:
            normalized = normalize_host(host)
        except URLValidationError:
            return False
        return normalized in self.targets


def load_scope_file(path: Path) -> AuthorizedScope:
    """Load a JSON scope file and reject malformed or expired authorization."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"could not read scope file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError("scope file must be a JSON object")

    raw_targets = raw.get("targets")
    expires = raw.get("expires")
    if (
        not isinstance(raw_targets, list)
        or not raw_targets
        or any(not isinstance(target, str) or not target.strip() for target in raw_targets)
    ):
        raise ValueError("scope file 'targets' must be a non-empty array of hosts or origins")
    if not isinstance(expires, str):
        raise ValueError("scope file requires an ISO date in 'expires'")
    try:
        expiry_date = date.fromisoformat(expires)
    except ValueError as exc:
        raise ValueError("scope file 'expires' must be an ISO date (YYYY-MM-DD)") from exc
    if expiry_date < datetime.now(timezone.utc).date():
        raise ValueError(f"scope file expired on {expires}")

    targets = frozenset(_normalize_target(target) for target in raw_targets)
    return AuthorizedScope(targets, expiry_date.isoformat())


def _normalize_target(target: str) -> str:
    value = target.strip()
    if "://" in value:
        parts = urlsplit(value)
        try:
            port = parts.port
        except ValueError as exc:
            raise ValueError("invalid target in scope file") from exc
        if (
            parts.scheme.lower() not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.path not in {"", "/"}
            or parts.query
            or parts.fragment
            or (port is not None and not 1 <= port <= 65535)
            or "*" in parts.hostname
        ):
            raise ValueError("invalid target in scope file")
        host = parts.hostname
    else:
        if "/" in value or "@" in value or "*" in value:
            raise ValueError("invalid target in scope file")
        host = value[1:-1] if value.startswith("[") and value.endswith("]") else value

    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        if ":" in host:
            raise ValueError("invalid target in scope file")
        try:
            return normalize_host(host)
        except URLValidationError as exc:
            raise ValueError("invalid target in scope file") from exc
