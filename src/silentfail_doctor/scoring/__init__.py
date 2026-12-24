"""Severity scoring and confidence calculation.

Scores are deterministic and documented so that a human or another model can
recompute them from the evidence alone. Nothing here depends on a language
model.
"""

from __future__ import annotations

from ..models import Finding, Severity

CRITICAL_MIN = 0.80
HIGH_MIN = 0.60
MEDIUM_MIN = 0.35
LOW_MIN = 0.15


def exit_code_from_findings(findings: list[Finding]) -> int:
    if any(f.severity == Severity.critical for f in findings):
        return 3
    if any(f.severity == Severity.high for f in findings):
        return 2
    if any(f.severity in (Severity.medium, Severity.low) for f in findings):
        return 1
    return 0


def compute_confidence(
    rule_confidence: float,
    evidence_count: int,
    baseline_strength: float,
) -> float:
    """Combine rule confidence, evidence completeness and baseline strength."""
    evidence_factor = min(1.0, evidence_count / 2.0)
    return 0.45 * rule_confidence + 0.30 * evidence_factor + 0.25 * baseline_strength


def finalize_findings(findings: list[Finding], run_count: int = 1) -> list[Finding]:
    """Refine scores and confidence without overriding the author's severity.

    Severity is a property of the rule, not of the evidence: a query-filter
    disjoint config is high severity whether it was found once or ten times,
    and a dry-run that rewrote the send cursor is critical regardless of how
    many log lines support it. The rule author already made that call per
    variant, so we preserve it.

    What finalize does adjust is the numeric score, which reflects evidence
    completeness, and the confidence. A finding backed by a single piece of
    evidence cannot keep the full score the author reserved for a well-
    supported finding.

        score = author_score * (0.4 + 0.6 * evidence_factor)
    """
    finalized: list[Finding] = []
    for finding in findings:
        evidence = min(1.0, len(finding.evidence) / 3.0)
        score = finding.severity_score * (0.4 + 0.6 * evidence)
        score = max(0.0, min(1.0, score))
        confidence = compute_confidence(
            finding.confidence,
            len(finding.evidence),
            0.7 if run_count >= 3 else 0.4,
        )
        finalized.append(Finding(
            id=finding.id,
            severity=finding.severity,
            severity_score=round(score, 4),
            confidence=round(confidence, 4),
            title=finding.title,
            category=finding.category,
            location=finding.location,
            evidence=finding.evidence,
            impact=finding.impact,
            remediation_ids=finding.remediation_ids,
            can_auto_fix=finding.can_auto_fix,
            status=finding.status,
        ))
    return finalized


__all__ = [
    "CRITICAL_MIN",
    "HIGH_MIN",
    "MEDIUM_MIN",
    "LOW_MIN",
    "exit_code_from_findings",
    "compute_confidence",
    "finalize_findings",
]