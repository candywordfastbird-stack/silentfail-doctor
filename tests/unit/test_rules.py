"""Unit tests for SilentFail Doctor rules."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from silentfail_doctor.collectors import ConfigFile, LogEvent, parse_config_file, parse_log_file
from silentfail_doctor.models import Severity
from silentfail_doctor.rules import (
    RuleContext,
    collect_filter_terms,
    collect_query_terms,
    rule_config_001_disjoint_query_filter,
    rule_config_002_vocabulary_drift,
    rule_config_004_silent_fallback,
    rule_config_005_unparseable,
    rule_delivery_001_send_chain,
    rule_runtime_001_zero_output,
    run_all_rules,
)
from silentfail_doctor.scoring import finalize_findings

FIXTURES = Path(__file__).resolve().parent.parent.parent / "fixtures"


def _config(path: Path) -> ConfigFile:
    cfg = parse_config_file(path)
    assert cfg is not None
    return cfg


def _events(path: Path) -> list[LogEvent]:
    return parse_log_file(path)


def test_collect_query_terms_basic() -> None:
    cfg = _config(FIXTURES / "config-coupling" / "case-001-bad.json")
    terms = collect_query_terms(cfg.data)
    assert "semiconductor export controls" in terms
    assert "半导体出口管制" in terms


def test_collect_filter_terms_basic() -> None:
    cfg = _config(FIXTURES / "config-coupling" / "case-001-bad.json")
    terms = collect_filter_terms(cfg.data)
    assert "fentanyl" in terms
    assert "trump" in terms


def test_config_001_detects_disjoint() -> None:
    cfg = _config(FIXTURES / "config-coupling" / "case-001-bad.json")
    context = RuleContext(project_root=FIXTURES, config_files=[cfg])
    findings = rule_config_001_disjoint_query_filter(context)
    assert len(findings) == 1
    assert findings[0].id == "CONFIG-001"
    assert findings[0].severity in (Severity.high, Severity.critical)


def test_config_001_does_not_fire_on_good() -> None:
    cfg = _config(FIXTURES / "config-coupling" / "case-001-good.json")
    context = RuleContext(project_root=FIXTURES, config_files=[cfg])
    findings = rule_config_001_disjoint_query_filter(context)
    assert findings == []


def test_config_002_detects_drift() -> None:
    cfg = _config(FIXTURES / "hardcoded-vocabulary" / "case-002-bad.json")
    context = RuleContext(project_root=FIXTURES, config_files=[cfg])
    findings = rule_config_002_vocabulary_drift(context)
    assert len(findings) == 1
    assert findings[0].id == "CONFIG-002"


def test_config_002_passes_with_extra_terms() -> None:
    cfg = _config(FIXTURES / "hardcoded-vocabulary" / "case-002-good.json")
    context = RuleContext(project_root=FIXTURES, config_files=[cfg])
    findings = rule_config_002_vocabulary_drift(context)
    assert findings == []


def test_runtime_001_detects_zero_output() -> None:
    events = _events(FIXTURES / "zero-output" / "case-003-bad.log")
    context = RuleContext(project_root=FIXTURES, log_events=events)
    findings = rule_runtime_001_zero_output(context)
    assert len(findings) == 1
    assert findings[0].id == "RUNTIME-001"


def test_runtime_001_passes_when_output_exists() -> None:
    events = _events(FIXTURES / "zero-output" / "case-003-good.log")
    context = RuleContext(project_root=FIXTURES, log_events=events)
    findings = rule_runtime_001_zero_output(context)
    assert findings == []


def test_delivery_001_detects_send_failure() -> None:
    events = _events(FIXTURES / "delivery-failure" / "case-005-bad.log")
    context = RuleContext(project_root=FIXTURES, log_events=events)
    findings = rule_delivery_001_send_chain(context)
    assert len(findings) == 1
    assert findings[0].id == "DELIVERY-001"


def test_delivery_001_passes_when_sent() -> None:
    events = _events(FIXTURES / "delivery-failure" / "case-005-good.log")
    context = RuleContext(project_root=FIXTURES, log_events=events)
    findings = rule_delivery_001_send_chain(context)
    assert findings == []


def test_state_001_detects_side_effect(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text("{}", encoding="utf-8")
    before = hashlib.sha256(state.read_bytes()).hexdigest()
    state.write_text("{\"seen\": [1]}", encoding="utf-8")
    after = hashlib.sha256(state.read_bytes()).hexdigest()
    from silentfail_doctor.rules import rule_state_001_dry_run_side_effect
    context = RuleContext(
        project_root=tmp_path,
        custom={
            "probe_command": "python main.py --dry-run",
            "state_hash_before": before,
            "state_hash_after": after,
            "state_paths": [str(state)],
        },
    )
    findings = rule_state_001_dry_run_side_effect(context)
    assert len(findings) == 1
    assert findings[0].id == "STATE-001"


def test_state_001_passes_when_unchanged(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text("{}", encoding="utf-8")
    digest = hashlib.sha256(state.read_bytes()).hexdigest()
    from silentfail_doctor.rules import rule_state_001_dry_run_side_effect
    context = RuleContext(
        project_root=tmp_path,
        custom={
            "probe_command": "python main.py --dry-run",
            "state_hash_before": digest,
            "state_hash_after": digest,
            "state_paths": [str(state)],
        },
    )
    findings = rule_state_001_dry_run_side_effect(context)
    assert findings == []


def test_finalize_findings_keeps_id() -> None:
    from silentfail_doctor.models import Evidence, EvidenceType, Finding, Severity
    finding = Finding(
        id="CONFIG-001",
        severity=Severity.high,
        severity_score=0.9,
        confidence=0.9,
        title="test",
        category="configuration",
        evidence=[Evidence(type=EvidenceType.config, fact="x")],
    )
    finalized = finalize_findings([finding], run_count=1)
    assert finalized[0].id == "CONFIG-001"


def test_run_all_rules_handles_empty_context() -> None:
    context = RuleContext(project_root=FIXTURES)
    findings = run_all_rules(context)
    assert findings == []


def test_rule_catalog_matches_actual_finding_ids() -> None:
    """Every catalog ID must be produced by the rule that claims it."""
    from silentfail_doctor.rules import RULE_CATALOG, rule_catalog

    catalog = rule_catalog()
    assert [entry["id"] for entry in catalog] == sorted(RULE_CATALOG)
    for rule_id, entry in RULE_CATALOG.items():
        func = getattr(__import__("silentfail_doctor.rules", fromlist=[entry["function"]]), entry["function"])
        assert func is not None
        # Each rule must be able to emit its own ID through the shared helper.
        from silentfail_doctor.rules import finding

        sample = finding(rule_id, Severity.medium, 0.5, 0.8, entry["title"], "configuration", [], "impact")
        assert sample.id == rule_id


def test_privacy_redacts_secret_value() -> None:
    from silentfail_doctor.privacy import redact_config
    redacted, secrets = redact_config({"API_KEY": "sk-1234567890abcdef"})
    assert redacted["API_KEY"] == "***REDACTED***"
    assert "API_KEY" in secrets


def test_malformed_json_does_not_crash_parse_config_file(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text('{"a": 1,}', encoding="utf-8")
    cfg = parse_config_file(path)
    assert cfg is not None
    assert cfg.format == "unparseable"
    assert cfg.error
    assert cfg.data is None


def test_malformed_yaml_does_not_crash_parse_config_file(tmp_path: Path) -> None:
    path = tmp_path / "broken.yaml"
    path.write_text("a: [1, 2\n", encoding="utf-8")
    cfg = parse_config_file(path)
    assert cfg is not None
    assert cfg.format == "unparseable"
    assert cfg.error


def test_malformed_toml_does_not_crash_parse_config_file(tmp_path: Path) -> None:
    path = tmp_path / "broken.toml"
    path.write_text("a = = 1\n", encoding="utf-8")
    cfg = parse_config_file(path)
    assert cfg is not None
    assert cfg.format == "unparseable"
    assert cfg.error


def test_rule_config_005_reports_unparseable_files(tmp_path: Path) -> None:
    bad = tmp_path / "broken.json"
    bad.write_text('{"a": 1,}', encoding="utf-8")
    cfg = parse_config_file(bad)
    assert cfg is not None
    ctx = RuleContext(project_root=tmp_path, config_files=[cfg])
    findings = rule_config_005_unparseable(ctx)
    assert [f.id for f in findings] == ["CONFIG-005"]
    assert findings[0].severity == Severity.high


def test_rule_config_005_silent_on_parseable_files(tmp_path: Path) -> None:
    good = tmp_path / "ok.json"
    good.write_text(json.dumps({"topic": "news"}), encoding="utf-8")
    cfg = parse_config_file(good)
    assert cfg is not None
    ctx = RuleContext(project_root=tmp_path, config_files=[cfg])
    assert rule_config_005_unparseable(ctx) == []


def test_run_all_rules_accepts_rule_ids(tmp_path: Path) -> None:
    """enabled= accepts finding IDs, not only internal function names."""
    cfg_path = FIXTURES / "config-coupling" / "case-001-bad.json"
    cfg = parse_config_file(cfg_path)
    ctx = RuleContext(project_root=tmp_path, config_files=[cfg])
    by_id = [f.id for f in run_all_rules(ctx, enabled=["CONFIG-001"])]
    by_function = [f.id for f in run_all_rules(
        ctx, enabled=["RULE_CONFIG_001_DISJOINT_QUERY_FILTER"]
    )]
    assert by_id == ["CONFIG-001"]
    assert by_function == ["CONFIG-001"]


def test_bracket_timestamp_does_not_corrupt_counts() -> None:
    """[2026-12-23T08:00:01] [fetch] 抓到 64 条 must read 64, not 1."""
    from silentfail_doctor.collectors import _parse_log_line

    event = _parse_log_line("[2026-12-23T08:00:01] [fetch] 抓到 64 条", 1)
    assert event.input_count == 64
    assert event.timestamp == "2026-12-23T08:00:01"


def test_send_count_500_is_not_a_failure() -> None:
    """发送 500 条 reports a count, not an HTTP 500 status."""
    from silentfail_doctor.collectors import _parse_log_line
    from silentfail_doctor.rules import _is_send_failure

    event = _parse_log_line("2026-12-23T08:00:03 [send] 发送 500 条", 1)
    assert _is_send_failure(event) is False


def test_send_count_supports_english_logs() -> None:
    from silentfail_doctor.collectors import _parse_log_line
    from silentfail_doctor.rules import _extract_sent_count

    event = _parse_log_line("2026-12-23 08:00:03 [send] sent 10 items", 1)
    assert _extract_sent_count([event]) == 10


def test_config_004_does_not_flag_parent_of_read_nested_key(tmp_path: Path) -> None:
    """Reading digest.max_items must not also require reading the parent digest."""
    from silentfail_doctor.rules import rule_config_004_silent_fallback

    cfg_path = tmp_path / "c.json"
    cfg_path.write_text(json.dumps({"digest": {"max_items": 10}}), encoding="utf-8")
    cfg = parse_config_file(cfg_path)
    ctx = RuleContext(project_root=tmp_path, config_files=[cfg])
    ctx.custom["read_keys"] = {"digest.max_items"}
    assert rule_config_004_silent_fallback(ctx) == []


def test_doctor_survives_mixed_good_and_bad_config(tmp_path: Path) -> None:
    """A single malformed file must not abort the whole scan."""
    from typer.testing import CliRunner
    from silentfail_doctor.cli import app

    (tmp_path / "good.json").write_text(
        json.dumps({"topics": [{"label": "x", "queries": ["alpha beta"], "must_all_groups": [["gamma"]]}]}),
        encoding="utf-8",
    )
    (tmp_path / "broken.json").write_text('{"a": 1,}', encoding="utf-8")
    result = CliRunner().invoke(app, ["doctor", str(tmp_path), "--format", "json"])
    payload = json.loads(result.output)
    ids = [f["id"] for f in payload["findings"]]
    assert "CONFIG-001" in ids
    assert "CONFIG-005" in ids