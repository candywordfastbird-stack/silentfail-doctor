"""Shared scan orchestration.

Both the CLI and the MCP server delegate to :func:`run_doctor`, so the scan
logic has a single implementation and a single test surface. The function is
pure: it takes paths and options, returns a result and an exit code, and never
touches the network or writes files unless explicitly asked.
"""

from __future__ import annotations

import hashlib
import subprocess
import time
from pathlib import Path
from typing import Any, Optional

from .collectors import find_files, parse_config_file, parse_log_file, summarize_state_file, walk_project
from .models import RedactionReport, ScanResult
from .remediation import suggest_for_finding
from .rules import RuleContext, aggregate_pipeline, run_all_rules
from .scoring import exit_code_from_findings, finalize_findings

SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _detect_project_root(path: str) -> Path:
    root = Path(path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"路径不存在: {path}")
    return root


def _resolve_input_path(value: str, root: Path) -> Path:
    """Resolve an optional config/log path without surprising relative paths.

    CLI paths are commonly written relative to the project root (``config.yaml``)
    but users also copy a repository-relative path while standing above that
    root (``examples/demo/config.yaml``). Prefer an existing path relative to
    the current working directory, then fall back to the project root. Absolute
    paths keep their normal meaning.
    """
    candidate = Path(value)
    if candidate.is_absolute():
        return candidate
    cwd_candidate = (Path.cwd() / candidate).resolve()
    if cwd_candidate.exists():
        return cwd_candidate
    return (root / candidate).resolve()


def _collect_context(
    root: Path,
    config_path: Optional[str],
    logs_path: Optional[str],
    scan_logs: bool = True,
    scan_state: bool = True,
) -> RuleContext:
    config_files = []
    log_events = []
    state_files = []

    if config_path:
        cfg = parse_config_file(_resolve_input_path(config_path, root))
        if cfg:
            config_files.append(cfg)

    # Keep the efficient single walk for the default scan, but explicit config
    # and log paths must remain independent. Supplying both is a normal CLI use
    # case and should not accidentally disable log collection.
    if not config_path and not logs_path and scan_logs and scan_state:
        # One walk, three buckets. Doing three separate find_files() calls
        # rglobbed the same tree three times per scan.
        buckets = walk_project(root)
        for path in buckets["config"]:
            cfg = parse_config_file(path)
            if cfg:
                config_files.append(cfg)
        if scan_logs:
            for path in buckets["log"]:
                log_events.extend(parse_log_file(path))
        if scan_state:
            for path in buckets["state"]:
                summary = summarize_state_file(path)
                if summary:
                    state_files.append(summary)
    else:
        if not config_path:
            for path in find_files(root, {".json", ".yaml", ".yml", ".toml", ".ini", ".env"}):
                cfg = parse_config_file(path)
                if cfg:
                    config_files.append(cfg)
        if scan_logs:
            if logs_path:
                logs_dir = _resolve_input_path(logs_path, root)
                if logs_dir.is_dir():
                    for path in find_files(logs_dir, {".log", ".txt", ".jsonl"}):
                        log_events.extend(parse_log_file(path))
                elif logs_dir.is_file():
                    log_events.extend(parse_log_file(logs_dir))
            else:
                for path in find_files(root, {".log", ".txt", ".jsonl"}):
                    log_events.extend(parse_log_file(path))
        if scan_state:
            for path in find_files(root, {".json", ".db", ".sqlite", ".sqlite3", ".yaml", ".yml"}):
                summary = summarize_state_file(path)
                if summary:
                    state_files.append(summary)

    return RuleContext(
        project_root=root,
        config_files=config_files,
        log_events=log_events,
        state_files=state_files,
    )


def _aggregate_pipeline(log_events: list[Any]) -> dict[str, dict[str, int]]:
    raw = aggregate_pipeline(log_events)
    return {
        name: {
            "input": counts.get("input", 0),
            "output": counts.get("output", 0),
            "drop": counts.get("drop", 0),
        }
        for name, counts in raw.items()
    }


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def run_doctor(
    project: str = ".",
    config: Optional[str] = None,
    logs: Optional[str] = None,
    min_severity: str = "high",
    scan_logs: bool = True,
    scan_state: bool = True,
) -> tuple[ScanResult, int]:
    """Run a read-only diagnostic scan and return the result plus exit code."""
    from .models import Severity, ScanSummary, Status

    root = _detect_project_root(project)
    started_at = time.monotonic()
    context = _collect_context(root, config, logs, scan_logs=scan_logs, scan_state=scan_state)
    findings = run_all_rules(context)
    findings = finalize_findings(findings, run_count=1)
    pipeline = _aggregate_pipeline(context.log_events) if scan_logs else {}

    if any(f.severity == Severity.critical for f in findings):
        status = Status.silent_failure
    elif any(f.severity in (Severity.high,) for f in findings):
        status = Status.silent_failure
    elif any(f.severity in (Severity.medium, Severity.low) for f in findings):
        status = Status.degraded
    else:
        status = Status.healthy

    summary = ScanSummary(
        status=status,
        critical=sum(1 for f in findings if f.severity == Severity.critical),
        high=sum(1 for f in findings if f.severity == Severity.high),
        medium=sum(1 for f in findings if f.severity == Severity.medium),
        low=sum(1 for f in findings if f.severity == Severity.low),
        info=sum(1 for f in findings if f.severity == Severity.info),
        pipeline=pipeline,
    )

    remediations: list = []
    for finding in findings:
        remediations.extend(suggest_for_finding(finding))

    floor = SEVERITY_ORDER.get(min_severity, SEVERITY_ORDER["high"])
    effective = [f for f in findings if SEVERITY_ORDER.get(f.severity.value, 0) >= floor]
    exit_code = exit_code_from_findings(effective)

    # Exit code 10 means a configuration file could not be parsed. This takes
    # priority over the severity-based codes because an unparseable config is a
    # precondition problem: the scan may have run on defaults, so the findings
    # below it are not trustworthy on their own.
    if any(f.id == "CONFIG-005" for f in effective):
        exit_code = 10

    from . import __version__

    duration_ms = int((time.monotonic() - started_at) * 1000)
    result = ScanResult(
        tool={"name": "SilentFail Doctor", "version": __version__},
        scan={
            "project_root": str(root),
            "started_at": _now(),
            "duration_ms": duration_ms,
            "read_only": True,
            "network_access": False,
            "config_files": [str(getattr(c, "path", "")) for c in context.config_files],
        },
        summary=summary,
        findings=findings,
        remediations=remediations,
        redactions=RedactionReport(
            secret_values_removed=True,
            paths_normalized=True,
            secret_fields_seen=[f for c in context.config_files for f in getattr(c, "secret_fields", [])],
        ),
    )
    return result, exit_code


def run_verify(project: str = ".", config: Optional[str] = None) -> tuple[ScanResult, int]:
    """Run a static-only check: no log files, no state probing.

    ``logs=None`` in :func:`run_doctor` means "scan every log file under the
    project root", not "scan nothing". Passing the scan flags explicitly keeps
    the verify contract honest and avoids hashing every json/yaml/db in the
    project for no benefit.
    """
    result, _ = run_doctor(
        project=project,
        config=config,
        logs=None,
        min_severity="info",
        scan_logs=False,
        scan_state=False,
    )
    # Verify is configuration-only: drop runtime/state/delivery findings.
    kept = [f for f in result.findings if f.category == "configuration"]
    from .models import Severity, ScanSummary, Status

    if any(f.severity == Severity.critical for f in kept):
        status = Status.silent_failure
    elif any(f.severity == Severity.high for f in kept):
        status = Status.silent_failure
    elif any(f.severity in (Severity.medium, Severity.low) for f in kept):
        status = Status.degraded
    else:
        status = Status.healthy
    result.summary = ScanSummary(
        status=status,
        critical=sum(1 for f in kept if f.severity == Severity.critical),
        high=sum(1 for f in kept if f.severity == Severity.high),
        medium=sum(1 for f in kept if f.severity == Severity.medium),
        low=sum(1 for f in kept if f.severity == Severity.low),
        info=sum(1 for f in kept if f.severity == Severity.info),
        pipeline={},
    )
    result.findings = kept
    return result, exit_code_from_findings(kept)


def run_probe(
    project: str,
    command: str,
    state_paths: list[str],
    timeout: int = 60,
) -> tuple[dict[str, Any], int]:
    """Execute a user-supplied dry-run command and compare state file hashes.

    This is the only entry point that executes arbitrary commands. Callers
    must opt in explicitly; it is never invoked by ``run_doctor``.

    A timeout bounds how long a stuck command can hang the scan, and the
    output is truncated rather than buffered unconditionally.
    """
    root = _detect_project_root(project)
    paths = [Path(p) for p in state_paths]
    if not paths:
        raise ValueError("probe 需要至少一个 state_path")

    before = {}
    for p in paths:
        if p.exists():
            before[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()

    try:
        proc = subprocess.run(
            command, shell=True, cwd=str(root),
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        payload = {
            "command": command,
            "project_root": str(root),
            "return_code": None,
            "stdout": (exc.stdout or "")[-2000:] if isinstance(exc.stdout, str) else "",
            "stderr": (exc.stderr or "")[-2000:] if isinstance(exc.stderr, str) else "",
            "state_paths": [_probe_uri(p, root) for p in state_paths],
            "changed": [],
            "safe": False,
            "timed_out": True,
        }
        return payload, 2

    after = {}
    for p in paths:
        if p.exists():
            after[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()

    changed = [str(p) for p in paths if before.get(str(p)) != after.get(str(p))]
    # Exit code 12 means the probe command itself failed, even though no state
    # file changed. Exit code 2 means state was modified. 0 means clean.
    if changed:
        exit_code = 2
    elif proc.returncode not in (0, None):
        exit_code = 12
    else:
        exit_code = 0
    payload = {
        "command": command,
        "project_root": str(root),
        "return_code": proc.returncode,
        "stdout": proc.stdout[-2000:],
        "stderr": proc.stderr[-2000:],
        "state_paths": [_probe_uri(p, root) for p in state_paths],
        "changed": [_probe_uri(p, root) for p in paths if before.get(str(p)) != after.get(str(p))],
        "safe": not changed,
    }
    return payload, exit_code


def _probe_uri(path: str, root: Path) -> str:
    """Return a project-relative path, falling back to the basename.

    ``--state-path`` can point anywhere on disk; echoing the absolute path back
    into the report contradicts the "paths normalized" privacy claim.
    """
    try:
        p = Path(path)
        return str(p.resolve().relative_to(root.resolve())).replace("\\", "/")
    except (ValueError, OSError):
        return Path(path).name


__all__ = [
    "run_doctor",
    "run_verify",
    "run_probe",
    "SEVERITY_ORDER",
]