"""Regression runner for the脱敏 fixture set.

Every case under fixtures/<category>/case-*.<ext> carries a matching
case-*.expect.json that declares which rules must fire and which must not.
This module loads each case, builds a RuleContext, runs the engine, and
asserts the expectation. It is the single source of truth for rule accuracy.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from silentfail_doctor.collectors import parse_config_file, parse_log_file
from silentfail_doctor.rules import RuleContext, run_all_rules
from silentfail_doctor.scoring import finalize_findings

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def _case_files() -> list[Path]:
    files: list[Path] = []
    for path in sorted(FIXTURES.rglob("case-*")):
        if path.name.endswith(".expect.json"):
            continue
        if path.name.startswith("_"):
            continue
        files.append(path)
    return files


def _expect_for(case: Path) -> dict:
    expect_path = case.parent / (case.stem + ".expect.json")
    if not expect_path.exists():
        pytest.fail(f"missing expectation file for {case}")
    return json.loads(expect_path.read_text(encoding="utf-8"))


def _build_context(case: Path) -> tuple[RuleContext, dict]:
    expect = _expect_for(case)
    ctx = RuleContext(project_root=FIXTURES)
    if case.suffix == ".json":
        cfg = parse_config_file(case)
        if cfg is not None:
            ctx.config_files = [cfg]
        ctx.custom.update(expect.get("context", {}))
        if "read_keys" in ctx.custom and isinstance(ctx.custom["read_keys"], list):
            ctx.custom["read_keys"] = set(ctx.custom["read_keys"])
    elif case.suffix == ".log":
        ctx.log_events = parse_log_file(case)
    return ctx, expect


_CASES = _case_files()


def _id(case: Path) -> str:
    return f"{case.parent.name}/{case.name}"


@pytest.mark.parametrize("case", _CASES, ids=[_id(c) for c in _CASES])
def test_fixture(case: Path) -> None:
    ctx, expect = _build_context(case)
    findings = run_all_rules(ctx, enabled=None)
    findings = finalize_findings(findings, run_count=1)
    found_ids = {f.id for f in findings}

    for must_find in expect.get("must_find", []):
        assert must_find in found_ids, f"{case}: expected {must_find} but got {found_ids}"

    for must_not in expect.get("must_not_find", []):
        assert must_not not in found_ids, f"{case}: expected {must_not} NOT to fire but it did"

    # The declared severity is part of the contract. Without this assertion a
    # regression that keeps the rule firing but drops its severity -- e.g.
    # CONFIG-001 high -> medium -- passes every other check while silently
    # disabling CI failures for that class of problem.
    expected_severity = expect.get("severity")
    if expected_severity:
        matching = [f for f in findings if f.id in expect.get("must_find", [])]
        assert matching, f"{case}: severity declared but no matching finding"
        for finding in matching:
            assert finding.severity.value == expected_severity, (
                f"{case}: {finding.id} severity is {finding.severity.value}, "
                f"expected {expected_severity}"
            )


def test_fixture_count() -> None:
    """Guardrail: the脱敏 set must stay at or above the plan minimum of 60."""
    assert len(_CASES) >= 60, f"only {len(_CASES)} cases, plan requires 60"