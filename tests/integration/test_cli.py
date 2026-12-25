"""Integration tests for the CLI and end-to-end scanning."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from silentfail_doctor.cli import app
from silentfail_doctor.reporters import render_json, render_markdown, render_sarif, render_terminal
from silentfail_doctor.models import Finding, Remediation, ScanResult, ScanSummary, Severity, Status

runner = CliRunner()


def _result() -> ScanResult:
    return ScanResult(
        scan={"started_at": "2026-12-23T00:00:00+08:00"},
        summary=ScanSummary(status=Status.silent_failure, high=1),
        findings=[
            Finding(
                id="CONFIG-001",
                severity=Severity.high,
                severity_score=0.82,
                confidence=0.95,
                title="查询词和过滤词没有有效交集",
                category="configuration",
                location="config.json",
                impact="结果可能被全部过滤",
            )
        ],
        remediations=[
            Remediation(
                id="FIX-001",
                finding_id="CONFIG-001",
                description="同步修改查询词和过滤词",
            )
        ],
    )


def test_render_terminal_contains_finding() -> None:
    text = render_terminal(_result())
    assert "CONFIG-001" in text
    assert "查询词和过滤词没有有效交集" in text


def test_render_json_is_valid_json() -> None:
    payload = render_json(_result())
    data = json.loads(payload)
    assert data["schema_version"] == "1.0"
    assert data["findings"][0]["id"] == "CONFIG-001"


def test_render_markdown_contains_finding() -> None:
    text = render_markdown(_result())
    assert "CONFIG-001" in text
    assert "FIX-001" in text


def test_render_sarif_is_valid_sarif() -> None:
    text = render_sarif(_result())
    data = json.loads(text)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"][0]["ruleId"] == "CONFIG-001"


def test_demo_accepts_repository_relative_config_and_logs() -> None:
    root = Path(__file__).resolve().parent.parent.parent
    demo = root / "examples" / "ai-news-digest"
    result = runner.invoke(app, [
        "doctor",
        str(demo),
        "--config",
        str(demo / "config.yaml"),
        "--logs",
        str(demo / "logs" / "run.log"),
        "--format",
        "json",
    ])
    assert result.exit_code == 2
    payload = json.loads(result.stdout)
    finding_ids = {finding["id"] for finding in payload["findings"]}
    assert {"CONFIG-001", "RUNTIME-001"} <= finding_ids
    assert payload["scan"]["project_root"] == str(demo.resolve())


def test_cli_doctor_on_bad_fixture(tmp_path: Path) -> None:
    fixture = Path(__file__).resolve().parent.parent.parent / "fixtures" / "config-coupling" / "case-001-bad.json"
    result = runner.invoke(app, ["doctor", str(tmp_path), "--config", str(fixture)])
    # CONFIG-001 is high severity, so the exit code must be exactly 2. The
    # previous assertion accepted 1/2/3, which meant the severity -> exit code
    # mapping was not actually being verified.
    assert result.exit_code == 2
    assert "CONFIG-001" in result.output


def test_cli_doctor_on_good_fixture(tmp_path: Path) -> None:
    fixture = Path(__file__).resolve().parent.parent.parent / "fixtures" / "config-coupling" / "case-001-good.json"
    result = runner.invoke(app, ["doctor", str(tmp_path), "--config", str(fixture)])
    assert result.exit_code == 0


def test_cli_rules_list() -> None:
    result = runner.invoke(app, ["rules-list"])
    assert result.exit_code == 0
    assert "CONFIG-001" in result.output or "rule_config_001" in result.output


def test_cli_verify_missing_path() -> None:
    result = runner.invoke(app, ["verify", "/nonexistent/path/xyz"])
    assert result.exit_code == 10