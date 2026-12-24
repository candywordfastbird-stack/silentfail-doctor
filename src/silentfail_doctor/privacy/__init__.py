"""Privacy helpers for SilentFail Doctor.

The tool never reads secret values, never prints them, and never uploads them.
What it can safely report is whether a secret-like variable exists, whether its
reference resolves, and whether the configuration is missing it.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

SECRET_SUFFIXES = (
    "KEY",
    "KEYS",
    "TOKEN",
    "TOKENS",
    "SECRET",
    "SECRETS",
    "PASSWORD",
    "PASSWORDS",
    "PASSWD",
    "PASSWDS",
    "CREDENTIAL",
    "CREDENTIALS",
    "PRIVATE_KEY",
    "PRIVATE_KEYS",
    "APIKEY",
    "APIKEYS",
    "API_KEY",
    "API_KEYS",
)

SECRET_HEADERS = (
    "authorization",
    "x-api-key",
    "x-auth-token",
    "cookie",
    "auth",
)

# Common cloud / key formats. These are intentionally conservative.
SECRET_VALUE_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),  # AWS access key
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),  # GitHub PAT
    re.compile(r"\bgho_[A-Za-z0-9]{20,}\b"),  # GitHub OAuth token
    re.compile(r"\bsk-[A-Za-z0-9T_-]{20,}\b"),  # OpenAI style key
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b"),  # bearer header
    re.compile(r"\b-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----\b"),  # PEM private key
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),  # Google API key
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),  # Slack token
)

REDACTED = "***REDACTED***"


def is_secret_field_name(name: str) -> bool:
    upper = str(name).strip().upper()
    if upper in SECRET_HEADERS:
        return True
    if upper in {
        "AUTH", "TOKEN", "TOKENS", "SECRET", "SECRETS",
        "PASSWORD", "PASSWORDS", "PASSWD", "PASSWDS",
        "CREDENTIAL", "CREDENTIALS",
    }:
        return True
    return any(upper.endswith(suffix) for suffix in SECRET_SUFFIXES)


def looks_like_secret_value(value: str) -> bool:
    if not isinstance(value, str) or len(value) < 8:
        return False
    return any(pattern.search(value) for pattern in SECRET_VALUE_PATTERNS)


def redact_text(text: str) -> str:
    """Replace any literal secret-looking value with a placeholder."""
    if not isinstance(text, str):
        return text
    redacted = text
    for pattern in SECRET_VALUE_PATTERNS:
        redacted = pattern.sub(REDACTED, redacted)
    return redacted


def normalize_path(path: str | Path, root: Path | None = None) -> str:
    """Return a path relative to the project root when possible."""
    try:
        p = Path(path)
    except TypeError:
        return str(path)
    if root is not None:
        try:
            return str(p.resolve().relative_to(root.resolve()))
        except ValueError:
            pass
    try:
        return str(p.resolve())
    except Exception:
        return str(p)


def redact_config(config: Any, seen_fields: list[str] | None = None) -> tuple[Any, list[str]]:
    """Walk a configuration structure and replace secret values.

    Returns the redacted copy and the list of field names that were treated as secrets.
    """
    secrets: list[str] = []
    if seen_fields is None:
        seen_fields = []

    def _redact(value: Any, key: Any = None, force: bool = False) -> Any:
        secret_key = key is not None and is_secret_field_name(str(key))
        # Record the secret field the first time we see it, not when propagating
        # the force flag into dict/list children (otherwise the same key is
        # appended once per descendant).
        if secret_key and not force:
            secrets.append(str(key))
        effective_force = force or secret_key
        if isinstance(value, dict):
            return {k: _redact(v, k, effective_force) for k, v in value.items()}
        if isinstance(value, list):
            # Propagate a secret key into list items so that
            # ``api_keys: ["plainvalue123"]`` is redacted, not left intact.
            return [_redact(v, key if secret_key else None, effective_force) for v in value]
        if isinstance(value, str):
            if effective_force:
                return REDACTED
            if looks_like_secret_value(value):
                return REDACTED
            return value
        return value

    redacted = _redact(config)
    for name in seen_fields:
        if name not in secrets:
            secrets.append(name)
    return redacted, secrets