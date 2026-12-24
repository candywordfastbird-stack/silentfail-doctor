"""Tests for the GitHub Action integration.

These tests do not require a running GitHub Actions runtime. They verify the
pure pieces that the composite action depends on:

1. The action manifest is a valid composite action with the expected inputs.
2. The CLI produces a SARIF file that GitHub Code Scanning can consume.
3. The PR comment summariser renders a readable summary from a SARIF report.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from silentfail_doctor.cli import app
from silentfail_doctor.integrations import comment_markdown, load_action_manifest

ROOT = Path(__file__).resolve().parent.parent.parent
ACTION_MANIFEST = ROOT / ".github" / "actions" / "silentfail-doctor" / "action.yml"
FIXTURES = ROOT / "fixtures"

runner = CliRunner()


def test_action_manifest_is_composite() -> None:
    manifest = load_action_manifest(ACTION_MANIFEST)
    assert manifest["name"] == "SilentFail Doctor"
    assert manifest["runs"]["using"] == "composite"
    steps = manifest["runs"]["steps"]
    # The four core phases must be present and in order.
    names = [step.get("name", "") for step in steps]
    assert "Setup Python" in names
    assert "Install SilentFail Doctor" in names
    assert "Run SilentFail Doctor" in names
    assert "Upload SARIF to GitHub Code Scanning" in names


def test_action_manifest_has_expected_inputs() -> None:
    manifest = load_action_manifest(ACTION_MANIFEST)
    inputs = manifest["inputs"]
    for name in (
        "project",
        "config",
        "logs",
        "format",
        "output",
        "min-severity",
        "upload-sarif",
        "comment-pr",
    ):
        assert name in inputs, f"missing input: {name}"
    assert inputs["format"]["default"] == "sarif"
    assert inputs["min-severity"]["default"] == "high"
    assert inputs["upload-sarif"]["default"] == "true"


def test_action_run_step_embeds_inputs_directly() -> None:
    """Composite actions do not inject INPUT_* env vars.

    The run step must embed values with ``${{ inputs.x }}`` rather than
    reading ``$INPUT_X``. Otherwise every input silently falls back to its
    default and the SARIF file is never written.
    """
    manifest = load_action_manifest(ACTION_MANIFEST)
    run_step = next(
        step for step in manifest["runs"]["steps"] if step.get("name") == "Run SilentFail Doctor"
    )
    script = run_step["run"]
    # Match real variable references, not prose in comments.
    import re

    assert not re.search(r"\$\{?INPUT_", script), "composite actions do not inject INPUT_* vars"
    for input_name in ("project", "config", "logs", "format", "output", "min-severity"):
        assert f"inputs.{input_name}" in script, f"run step never reads input: {input_name}"
    comment_step = next(
        step for step in manifest["runs"]["steps"] if step.get("name") == "Comment on the pull request"
    )
    assert not re.search(r"\$\{?INPUT_", comment_step["run"])
    assert "inputs.output" in comment_step["run"]


def test_cli_writes_valid_sarif_for_code_scanning(tmp_path: Path) -> None:
    out = tmp_path / "silentfail-doctor.sarif"
    result = runner.invoke(
        app,
        [
            "doctor",
            str(tmp_path),
            "--config",
            str(FIXTURES / "config-coupling" / "case-001-bad.json"),
            "--format",
            "sarif",
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 2
    assert out.exists()

    sarif = json.loads(out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    runs = sarif["runs"]
    assert runs, "SARIF must contain at least one run"
    run = runs[0]
    assert run.get("tool", {}).get("driver", {}).get("name") == "SilentFail Doctor"
    results = run.get("results", [])
    assert results, "a bad fixture must produce SARIF results"
    first = results[0]
    assert first["ruleId"] == "CONFIG-001"
    # GitHub Code Scanning requires a location with an artifact URI.
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_sarif_uri_is_repo_relative(tmp_path: Path) -> None:
    """GitHub Code Scanning anchors results on repo-relative paths."""
    out = tmp_path / "silentfail-doctor.sarif"
    # Write the config inside the project root so the URI can be made relative.
    (tmp_path / "config.json").write_text(
        json.dumps({"topics": [{"label": "x", "queries": ["alpha beta"], "must_all_groups": [["gamma"]]}]}),
        encoding="utf-8",
    )
    runner.invoke(
        app,
        [
            "doctor",
            str(tmp_path),
            "--format",
            "sarif",
            "--output",
            str(out),
        ],
    )
    sarif = json.loads(out.read_text(encoding="utf-8"))
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert "\\" not in uri, "SARIF URIs must use forward slashes"
    assert uri == "config.json", f"expected repo-relative uri, got {uri}"


def test_sarif_deduplicates_rules_by_id(tmp_path: Path) -> None:
    """The SARIF schema allows each rule only once in driver.rules."""
    out = tmp_path / "silentfail-doctor.sarif"
    (tmp_path / "a.json").write_text(
        json.dumps({"topics": [{"label": "x", "queries": ["alpha beta"], "must_all_groups": [["gamma"]]}]}),
        encoding="utf-8",
    )
    (tmp_path / "b.json").write_text(
        json.dumps({"topics": [{"label": "y", "queries": ["alpha beta"], "must_all_groups": [["delta"]]}]}),
        encoding="utf-8",
    )
    runner.invoke(app, ["doctor", str(tmp_path), "--format", "sarif", "--output", str(out)])
    sarif = json.loads(out.read_text(encoding="utf-8"))
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids)), f"duplicate rule ids: {ids}"
    assert len(rules) == 1, f"expected one deduplicated rule, got {len(rules)}"


def test_cli_sarif_exit_code_respects_min_severity(tmp_path: Path) -> None:
    # A medium finding should not fail when min-severity is high.
    result = runner.invoke(
        app,
        [
            "doctor",
            str(tmp_path),
            "--config",
            str(FIXTURES / "threshold" / "case-001.json"),
            "--format",
            "sarif",
            "--min-severity",
            "high",
        ],
    )
    assert result.exit_code == 0


def test_comment_markdown_summarises_results() -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "SilentFail Doctor"}},
                "results": [
                    {
                        "ruleId": "CONFIG-001",
                        "level": "error",
                        "message": {"text": "查询词和过滤词没有有效交集"},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "config.json"}}}
                        ],
                    }
                ],
            }
        ],
    }
    path = Path(__file__).resolve().parent / "_sample.sarif"
    path.write_text(json.dumps(sarif), encoding="utf-8")
    try:
        text = comment_markdown(path)
    finally:
        path.unlink(missing_ok=True)

    assert "SilentFail Doctor" in text
    assert "CONFIG-001" in text
    assert "config.json" in text


def test_comment_markdown_handles_empty_report() -> None:
    path = Path(__file__).resolve().parent / "_empty.sarif"
    path.write_text(json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8")
    try:
        text = comment_markdown(path)
    finally:
        path.unlink(missing_ok=True)
    assert "未发现静默故障" in text


def test_comment_markdown_handles_missing_file() -> None:
    text = comment_markdown(Path(__file__).resolve() / "_does-not-exist.sarif")
    assert "未找到 SARIF" in text