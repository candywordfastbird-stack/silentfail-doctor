"""Canonical data models for SilentFail Doctor.

These types are shared across collectors, rules, scoring, and reporters so that
every adapter output and every finding uses the same vocabulary.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


SCHEMA_VERSION = "1.0"


def _package_version() -> str:
    """Read the package version lazily to avoid a circular import.

    ``__init__.py`` imports this module, so importing ``silentfail_doctor``
    here would recurse. The default factory only runs when a ScanResult is
    constructed without an explicit ``tool`` field, which is rare enough that
    the deferred import costs nothing.
    """
    try:
        from . import __version__  # noqa: WPS433 - intentional lazy import
        return __version__
    except Exception:  # pragma: no cover - defensive
        return "0.0.0"


class Status(str, Enum):
    healthy = "healthy"
    degraded = "degraded"
    silent_failure = "silent-failure"
    unknown = "unknown"


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Format(str, Enum):
    """Output formats accepted by ``--format``.

    Using an enum instead of a free-form string means an unknown value is
    rejected at the boundary instead of silently falling back to terminal
    output -- which previously made a CI pipeline expect SARIF and receive
    Chinese prose with exit code 0.
    """

    terminal = "terminal"
    json = "json"
    markdown = "markdown"
    sarif = "sarif"


class FindingStatus(str, Enum):
    open = "open"
    fixed = "fixed"
    suppressed = "suppressed"


class EvidenceType(str, Enum):
    config = "config"
    runtime = "runtime"
    state = "state"
    code = "code"
    task = "task"


class Evidence(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: EvidenceType
    fact: str
    location: str | None = None
    raw_ref: str | None = None


class Finding(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    severity: Severity
    severity_score: float
    confidence: float
    title: str
    category: str
    location: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    impact: str = ""
    remediation_ids: list[str] = Field(default_factory=list)
    can_auto_fix: bool = False
    status: FindingStatus = FindingStatus.open


class Remediation(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    finding_id: str
    description: str
    applies_to: str | None = None
    command: str | None = None
    diff: str | None = None
    can_auto_apply: bool = False
    requires_confirmation: bool = True


class PipelineStage(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    input_count: int | None = None
    output_count: int | None = None
    drop_count: int | None = None
    note: str | None = None


class ScanSummary(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: Status = Status.unknown
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    pipeline: dict[str, dict[str, int]] = Field(default_factory=dict)
    last_success_at: str | None = None
    last_failure_at: str | None = None
    config_changed_recently: bool = False


class RedactionReport(BaseModel):
    model_config = ConfigDict(extra="allow")

    secret_values_removed: bool = True
    paths_normalized: bool = True
    secret_fields_seen: list[str] = Field(default_factory=list)


class ScanResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    schema_version: str = SCHEMA_VERSION
    tool: dict[str, str] = Field(default_factory=lambda: {
        "name": "SilentFail Doctor",
        "version": _package_version(),
    })
    scan: dict[str, Any] = Field(default_factory=dict)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    findings: list[Finding] = Field(default_factory=list)
    remediations: list[Remediation] = Field(default_factory=list)
    redactions: RedactionReport = Field(default_factory=RedactionReport)


def stable_sort_key(value: Any) -> str:
    """Return a deterministic string key for JSON output ordering."""
    if isinstance(value, BaseModel):
        return value.model_dump_json()
    if isinstance(value, dict):
        return "{" + ",".join(f"{k}:{stable_sort_key(v)}" for k, v in sorted(value.items())) + "}"
    if isinstance(value, list):
        return "[" + ",".join(stable_sort_key(v) for v in value) + "]"
    if value is None:
        return "null"
    return str(value)