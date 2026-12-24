"""Golden tests: known fixtures must produce known findings."""

from __future__ import annotations

from pathlib import Path

from silentfail_doctor.collectors import parse_config_file, parse_log_file
from silentfail_doctor.rules import (
    RuleContext,
    rule_config_001_disjoint_query_filter,
    rule_config_002_vocabulary_drift,
    rule_delivery_001_send_chain,
    rule_runtime_001_zero_output,
)
from silentfail_doctor.scoring import finalize_findings

FIXTURES = Path(__file__).resolve().parent.parent.parent / "fixtures"


def _cfg(name: str):
    return parse_config_file(FIXTURES / name)


def _log(name: str):
    return parse_log_file(FIXTURES / name)


def test_golden_config_coupling_bad() -> None:
    cfg = _cfg("config-coupling/case-001-bad.json")
    ctx = RuleContext(project_root=FIXTURES, config_files=[cfg])
    findings = finalize_findings(rule_config_001_disjoint_query_filter(ctx))
    assert findings and findings[0].id == "CONFIG-001"


def test_golden_config_coupling_good() -> None:
    cfg = _cfg("config-coupling/case-001-good.json")
    ctx = RuleContext(project_root=FIXTURES, config_files=[cfg])
    findings = rule_config_001_disjoint_query_filter(ctx)
    assert findings == []


def test_golden_vocabulary_drift_bad() -> None:
    cfg = _cfg("hardcoded-vocabulary/case-002-bad.json")
    ctx = RuleContext(project_root=FIXTURES, config_files=[cfg])
    findings = rule_config_002_vocabulary_drift(ctx)
    assert findings and findings[0].id == "CONFIG-002"


def test_golden_vocabulary_drift_good() -> None:
    cfg = _cfg("hardcoded-vocabulary/case-002-good.json")
    ctx = RuleContext(project_root=FIXTURES, config_files=[cfg])
    findings = rule_config_002_vocabulary_drift(ctx)
    assert findings == []


def test_golden_zero_output_bad() -> None:
    events = _log("zero-output/case-003-bad.log")
    ctx = RuleContext(project_root=FIXTURES, log_events=events)
    findings = rule_runtime_001_zero_output(ctx)
    assert findings and findings[0].id == "RUNTIME-001"


def test_golden_zero_output_good() -> None:
    events = _log("zero-output/case-003-good.log")
    ctx = RuleContext(project_root=FIXTURES, log_events=events)
    findings = rule_runtime_001_zero_output(ctx)
    assert findings == []


def test_golden_delivery_bad() -> None:
    events = _log("delivery-failure/case-005-bad.log")
    ctx = RuleContext(project_root=FIXTURES, log_events=events)
    findings = rule_delivery_001_send_chain(ctx)
    assert findings and findings[0].id == "DELIVERY-001"


def test_golden_delivery_good() -> None:
    events = _log("delivery-failure/case-005-good.log")
    ctx = RuleContext(project_root=FIXTURES, log_events=events)
    findings = rule_delivery_001_send_chain(ctx)
    assert findings == []