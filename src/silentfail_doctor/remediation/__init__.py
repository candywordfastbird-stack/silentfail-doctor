"""Remediation suggestions.

Remediations are generated from findings but are never applied by default.
Every suggestion records what would change, why, and what evidence supports it.
"""

from __future__ import annotations

from typing import Any

from ..models import Finding, Remediation


def suggest_for_finding(finding: Finding) -> list[Remediation]:
    """Return remediation suggestions for a finding.

    Every ``command`` field must reference a subcommand that actually exists
    on the CLI. Suggestions are the main trust-building surface of the tool,
    so a command that produces "No such command" is worse than no command.
    """
    suggestions: list[Remediation] = []
    explain = f"silentfail-doctor rules-explain {finding.id}"
    if finding.id == "CONFIG-001":
        suggestions.append(Remediation(
            id="FIX-001",
            finding_id=finding.id,
            description="同步修改查询词和过滤词，或使用保守的单组规则",
            applies_to="must_all_groups",
            command=explain,
            can_auto_apply=False,
            requires_confirmation=True,
        ))
    elif finding.id == "CONFIG-002":
        suggestions.append(Remediation(
            id="FIX-002",
            finding_id=finding.id,
            description="把 extra_terms 写进配置，让词表随主题变化",
            applies_to="extra_terms",
            command=explain,
            can_auto_apply=False,
            requires_confirmation=True,
        ))
    elif finding.id == "RUNTIME-001":
        suggestions.append(Remediation(
            id="FIX-003",
            finding_id=finding.id,
            description="先定位首个零输出阶段，再检查对应规则",
            applies_to="pipeline",
            command="silentfail-doctor doctor ./project --format json",
            can_auto_apply=False,
            requires_confirmation=True,
        ))
    elif finding.id == "STATE-001":
        suggestions.append(Remediation(
            id="FIX-004",
            finding_id=finding.id,
            description="让 dry-run 分支在任何持久化之前返回，或显式短路写状态",
            applies_to="dry_run",
            can_auto_apply=False,
            requires_confirmation=True,
        ))
    elif finding.id == "DELIVERY-001":
        suggestions.append(Remediation(
            id="FIX-005",
            finding_id=finding.id,
            description="检查发送函数是否有成功确认，凭据变量是否解析，重试是否耗尽",
            applies_to="delivery",
            command="silentfail-doctor verify",
            can_auto_apply=False,
            requires_confirmation=True,
        ))
    elif finding.id == "CONFIG-003":
        suggestions.append(Remediation(
            id="FIX-006",
            finding_id=finding.id,
            description="降低阈值到历史可达范围，或增加样本量后再评估",
            applies_to="threshold",
            command=explain,
            can_auto_apply=False,
            requires_confirmation=True,
        ))
    elif finding.id == "CONFIG-004":
        suggestions.append(Remediation(
            id="FIX-007",
            finding_id=finding.id,
            description="检查配置键名是否与代码读取的键名一致，修正拼写或补上默认值",
            applies_to="config keys",
            command=explain,
            can_auto_apply=False,
            requires_confirmation=True,
        ))
    elif finding.id == "CONFIG-005":
        suggestions.append(Remediation(
            id="FIX-008",
            finding_id=finding.id,
            description="修正配置文件语法，或确认该文件确实需要被读取",
            applies_to="config file",
            command=explain,
            can_auto_apply=False,
            requires_confirmation=True,
        ))
    return suggestions


def render_markdown(remediations: list[Remediation]) -> str:
    if not remediations:
        return "无修复建议。"
    lines = ["## 修复建议", ""]
    for item in remediations:
        lines.append(f"- **{item.id}**：{item.description}")
        if item.command:
            lines.append(f"  ```bash\n  {item.command}\n  ```")
    return "\n".join(lines)


def to_jsonable(obj: Any) -> Any:
    if isinstance(obj, list):
        return [to_jsonable(v) for v in obj]
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    return obj