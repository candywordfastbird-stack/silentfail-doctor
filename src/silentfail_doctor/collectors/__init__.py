"""File and log collectors.

Everything in here is read-only. Collectors turn raw files into a small set of
normalized structures that the rule engine can consume without caring about the
original file format.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..privacy import redact_config, redact_text

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]


CONFIG_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".ini", ".env"}
LOG_EXTENSIONS = {".log", ".txt", ".jsonl"}
STATE_EXTENSIONS = {".json", ".db", ".sqlite", ".sqlite3", ".yaml", ".yml"}

# Bounds so a single scan cannot be turned into a denial of service by a
# maliciously large repository. Files over the size limit are skipped with a
# note rather than read whole into memory.
MAX_SCAN_FILES = 500
MAX_CONFIG_BYTES = 2 * 1024 * 1024      # 2 MiB
MAX_LOG_BYTES = 10 * 1024 * 1024        # 10 MiB
MAX_STATE_BYTES = 50 * 1024 * 1024      # 50 MiB


@dataclass
class ConfigFile:
    path: Path
    format: str
    raw: str
    data: Any
    redacted: Any
    secret_fields: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class LogEvent:
    timestamp: str | None
    stage: str | None
    event_type: str | None
    input_count: int | None = None
    output_count: int | None = None
    drop_count: int | None = None
    message: str = ""
    raw: str = ""
    line: int = 0


def parse_config_file(path: Path) -> ConfigFile | None:
    if not path.exists() or not path.is_file():
        return None
    suffix = path.suffix.lower()
    try:
        size = path.stat().st_size
    except OSError:
        return None
    if size > MAX_CONFIG_BYTES:
        return ConfigFile(
            path=path,
            format="skipped",
            raw="",
            data=None,
            redacted=None,
            error=f"文件过大 ({size} bytes)，超过上限 {MAX_CONFIG_BYTES} bytes，已跳过",
        )
    raw = path.read_text(encoding="utf-8", errors="replace")

    # Each parser is wrapped individually. A single malformed file must not
    # take the whole scan down -- this tool exists to tell users their
    # configuration is broken, so crashing on broken configuration is the
    # one failure mode we cannot afford.
    parsers = {
        ".json": ("json", json.loads),
        ".yaml": ("yaml", yaml.safe_load),
        ".yml": ("yaml", yaml.safe_load),
        ".toml": ("toml", tomllib.loads),
        ".ini": ("ini", _parse_ini),
        ".env": ("env", _parse_env),
    }
    entry = parsers.get(suffix)
    if entry is None:
        return None
    fmt, parser = entry
    try:
        data = parser(raw)
    except Exception as exc:  # noqa: BLE001 - any parse failure is reported, not raised
        return ConfigFile(
            path=path,
            format="unparseable",
            raw=raw,
            data=None,
            redacted=None,
            error=f"{type(exc).__name__}: {exc}",
        )
    if data is None:
        data = {}
    if not isinstance(data, (dict, list)):
        data = {"value": data}
    redacted, secrets = redact_config(data)
    return ConfigFile(
        path=path,
        format=fmt,
        raw=raw,
        data=data,
        redacted=redacted,
        secret_fields=secrets,
    )


def parse_log_file(path: Path) -> list[LogEvent]:
    if not path.exists() or not path.is_file():
        return []
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size > MAX_LOG_BYTES:
        return []
    events: list[LogEvent] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        event = _parse_log_line(line, line_no)
        if event is not None:
            events.append(event)
    return events


def _parse_log_line(line: str, line_no: int) -> LogEvent | None:
    stripped = line.strip()
    if not stripped:
        return None
    # Redact at parse time so every downstream consumer (rules, reporters,
    # SARIF, JSON, markdown) gets clean text. Without this, a token that
    # appears in a webhook-failure log line leaks verbatim into the report.
    stripped = redact_text(stripped)
    raw_timestamp = _extract_timestamp(stripped)
    timestamp = raw_timestamp.strip("[]") if raw_timestamp else None
    rest = stripped
    if raw_timestamp:
        rest = stripped[len(raw_timestamp):].lstrip()
    stage = _extract_stage(rest)
    counts = _extract_counts(rest)
    event_type = _infer_event_type(rest, counts)
    return LogEvent(
        timestamp=timestamp,
        stage=stage,
        event_type=event_type,
        input_count=counts.get("input"),
        output_count=counts.get("output"),
        drop_count=counts.get("drop"),
        message=stripped,
        raw=stripped,
        line=line_no,
    )


def _extract_timestamp(text: str) -> str | None:
    """Return the raw matched timestamp prefix, including brackets if present.

    The raw match is returned (not the bracket-stripped form) so callers can
    slice ``text[len(timestamp):]`` correctly. ``[2026-12-23T08:00:01]``
    returns ``[2026-12-23T08:00:01]``; the caller strips brackets when it
    needs a clean value. Returning the stripped form instead made the slice
    land one character inside the brackets and silently corrupted counts.
    """
    match = re.match(r"^\[?\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\]?", text)
    if match:
        return match.group(0)
    return None


def _extract_stage(text: str) -> str | None:
    for keyword in (
        "fetch", "parse", "filter", "dedup", "deduplicate", "summarize",
        "generate", "send", "push", "delivery", "extract", "load", "transform",
    ):
        if re.search(rf"\b{keyword}\b", text, re.IGNORECASE):
            return keyword
    return None


def _extract_counts(text: str) -> dict[str, int]:
    """Extract the single count reported on a log line.

    A line usually reports one number. We classify it as input, output, or drop
    based on the surrounding keywords so the rule engine can build a pipeline.
    """
    match = re.search(r"(\d{1,8})", text)
    if not match:
        return {}
    value = int(match.group(1))
    lowered = text.lower()
    # 过滤后 N 条 means N items survived the filter, which is an output.
    # 过滤掉 / 丢弃 / removed / dropped means items were discarded.
    if any(k in lowered for k in ("过滤掉", "丢弃", "removed", "dropped", "filtered out", "丢弃了")):
        return {"drop": value}
    if "过滤后" in lowered or any(k in lowered for k in ("生成", "generate", "kept", "output", "delivered", "通过", "推送", "发送", "sent", "webhook")):
        return {"output": value}
    if any(k in lowered for k in ("抓到", "fetched", "input", "received", "raw", "解析", "parse")):
        return {"input": value}
    return {}


def _infer_event_type(text: str, counts: dict[str, int]) -> str | None:
    if "error" in text.lower() or "traceback" in text.lower() or "exception" in text.lower():
        return "error"
    if "warn" in text.lower():
        return "warning"
    if counts:
        return "stage_end"
    return None


def _parse_ini(raw: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    current_section: str | None = None
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current_section = line[1:-1]
            result.setdefault(current_section, {})
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            if current_section:
                result[current_section][key] = value
            else:
                result[key] = value
    return result


def _parse_env(raw: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        result[key] = value
    return result


def find_files(root: Path, extensions: set[str]) -> list[Path]:
    """Return files with matching extensions, excluding common noise directories.

    The result is capped at :data:`MAX_SCAN_FILES` so a repository with tens of
    thousands of generated files cannot turn one scan into a long-running job.
    """
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".pytest_cache"}
    found: list[Path] = []
    for path in root.rglob("*"):
        if len(found) >= MAX_SCAN_FILES:
            break
        if not path.is_file():
            continue
        if any(part in skip_dirs for part in path.parts):
            continue
        if path.suffix.lower() in extensions:
            found.append(path)
    return sorted(found)


def walk_project(root: Path) -> dict[str, list[Path]]:
    """Walk the project tree once and bucket files by role.

    The previous implementation called :func:`find_files` three times per scan
    (config, log, state), each doing a full ``rglob``. This does one walk and
    dispatches every file to the right bucket, which also makes the per-role
    caps easy to enforce.
    """
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".pytest_cache"}
    buckets: dict[str, list[Path]] = {
        "config": [],
        "log": [],
        "state": [],
        "other": [],
    }
    for path in root.rglob("*"):
        total = sum(len(v) for v in buckets.values())
        if total >= MAX_SCAN_FILES:
            break
        if not path.is_file():
            continue
        if any(part in skip_dirs for part in path.parts):
            continue
        suffix = path.suffix.lower()
        if suffix in CONFIG_EXTENSIONS:
            buckets["config"].append(path)
        elif suffix in LOG_EXTENSIONS:
            buckets["log"].append(path)
        elif suffix in STATE_EXTENSIONS:
            buckets["state"].append(path)
        else:
            buckets["other"].append(path)
    for bucket in buckets.values():
        bucket.sort()
    return buckets


def summarize_state_file(path: Path) -> dict[str, Any] | None:
    """Return a lightweight summary of a state file without reading secrets."""
    if not path.exists():
        return None
    suffix = path.suffix.lower()
    summary: dict[str, Any] = {
        "path": str(path),
        "exists": True,
        "size_bytes": path.stat().st_size,
        "sha256": None,
    }
    try:
        summary["sha256"] = hashlib_file(path)
    except Exception:
        summary["sha256"] = None
    if suffix == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            summary["type"] = "json"
            summary["keys"] = list(data.keys())[:20] if isinstance(data, dict) else None
            summary["record_count"] = len(data) if isinstance(data, list) else None
        except Exception:
            summary["type"] = "unparseable"
    elif suffix in {".sqlite", ".sqlite3", ".db"}:
        summary["type"] = "sqlite"
    else:
        summary["type"] = suffix.lstrip(".") or "unknown"
    return summary


def hashlib_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()