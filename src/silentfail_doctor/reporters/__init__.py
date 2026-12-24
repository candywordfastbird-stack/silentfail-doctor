"""Report renderers for terminal, JSON, Markdown, and SARIF output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..models import Finding, Format, ScanResult, Severity


def render_terminal(result: ScanResult) -> str:
    lines: list[str] = []
    lines.append(f"状态：{result.summary.status.value}")
    lines.append("")
    if not result.findings:
        lines.append("未发现需要处理的问题。")
        return "\n".join(lines)
    for finding in sorted(result.findings, key=lambda f: f.severity_score, reverse=True):
        lines.append(f"[{finding.severity.value.upper()}] {finding.id} {finding.title}")
        lines.append(f"  位置：{finding.location or '未知'}")
        lines.append(f"  置信度：{finding.confidence:.2f}")
        for evidence in finding.evidence:
            lines.append(f"  证据：{evidence.fact}")
        if finding.impact:
            lines.append(f"  影响：{finding.impact}")
        lines.append("")
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    payload = result.model_dump()
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)


def render_markdown(result: ScanResult) -> str:
    lines: list[str] = ["# SilentFail Doctor 诊断报告", ""]
    lines.append(f"状态：**{result.summary.status.value}**")
    lines.append(f"扫描时间：{result.scan.get('started_at', '未知')}")
    lines.append("")
    lines.append("## 摘要")
    lines.append("")
    lines.append(f"- 严重：{result.summary.critical}")
    lines.append(f"- 高风险：{result.summary.high}")
    lines.append(f"- 中风险：{result.summary.medium}")
    lines.append(f"- 低风险：{result.summary.low}")
    if result.summary.pipeline:
        lines.append("")
        lines.append("### 流水线数量")
        lines.append("")
        lines.append("| 阶段 | 输入 | 输出 | 丢弃 |")
        lines.append("|---|---:|---:|---:|")
        for name, counts in result.summary.pipeline.items():
            lines.append(f"| {name} | {counts.get('input', 0)} | {counts.get('output', 0)} | {counts.get('drop', 0)} |")
    if result.findings:
        lines.append("")
        lines.append("## 主要问题")
        lines.append("")
        for finding in sorted(result.findings, key=lambda f: f.severity_score, reverse=True):
            lines.append(f"### [{finding.severity.value.upper()}] {finding.id} {finding.title}")
            lines.append("")
            lines.append(f"- 位置：{finding.location or '未知'}")
            lines.append(f"- 置信度：{finding.confidence:.2f}")
            if finding.impact:
                lines.append(f"- 影响：{finding.impact}")
            lines.append("")
            lines.append("证据：")
            for evidence in finding.evidence:
                lines.append(f"- {evidence.fact}")
            lines.append("")
    if result.remediations:
        lines.append("## 修复建议")
        lines.append("")
        for item in result.remediations:
            lines.append(f"- **{item.id}**：{item.description}")
            if item.command:
                lines.append(f"  ```bash\n  {item.command}\n  ```")
        lines.append("")
    lines.append("## 安全说明")
    lines.append("")
    lines.append(f"- 未读取或输出密钥值：{result.redactions.secret_values_removed}")
    lines.append(f"- 路径已规范化：{result.redactions.paths_normalized}")
    return "\n".join(lines)


def render_sarif(result: ScanResult) -> str:
    """Render a minimal SARIF 2.1.0 document.

    The artifact URI is made relative to the project root and uses forward
    slashes, because GitHub Code Scanning anchors results on repo-relative
    paths. Absolute Windows paths with backslashes cannot be mapped to a file
    in the repository. Rules are de-duplicated by id: the SARIF schema allows
    each rule to appear only once in driver.rules.
    """
    root = result.scan.get("project_root")
    rules_by_id: dict[str, dict[str, Any]] = {}
    results = []
    for finding in result.findings:
        rule_id = finding.id
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.impact or finding.title},
                "defaultConfiguration": {"level": _sarif_level(finding.severity)},
            }
        results.append({
            "ruleId": rule_id,
            "level": _sarif_level(finding.severity),
            "message": {"text": finding.impact or finding.title},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _sarif_uri(finding.location, root),
                    },
                },
            }],
        })
    document = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": result.tool.get("name", "silentfail-doctor"),
                    "version": result.tool.get("version", "0.1.0"),
                    "rules": list(rules_by_id.values()),
                },
            },
            "results": results,
        }],
    }
    import json as _json
    return _json.dumps(document, ensure_ascii=False, indent=2)


def _sarif_uri(location: str | None, root: str | None) -> str:
    """Return a repo-relative, forward-slash URI for a finding location.

    Files outside the project root fall back to their basename, because
    GitHub Code Scanning cannot map an absolute path to a repository file.
    """
    if not location:
        return "config.json"
    try:
        path = Path(location)
    except TypeError:
        return str(location).replace("\\", "/")
    if root:
        try:
            relative = path.resolve().relative_to(Path(root).resolve())
            return str(relative).replace("\\", "/")
        except (ValueError, OSError):
            pass
    return path.name.replace("\\", "/")


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.critical, Severity.high):
        return "error"
    if severity == Severity.medium:
        return "warning"
    if severity == Severity.low:
        return "note"
    return "none"


def render(result: ScanResult, fmt: str | Format = "terminal") -> str:
    # Accept both the enum and its string value so callers that still pass a
    # plain string keep working. An unknown value is rejected rather than
    # silently falling back to terminal output.
    if isinstance(fmt, Format):
        value = fmt.value
    else:
        value = str(fmt).lower()
    try:
        format_enum = Format(value)
    except ValueError as exc:
        raise ValueError(
            f"未知的输出格式: {fmt!r}。可选值: {', '.join(f.value for f in Format)}"
        ) from exc
    if format_enum == Format.json:
        return render_json(result)
    if format_enum == Format.markdown:
        return render_markdown(result)
    if format_enum == Format.sarif:
        return render_sarif(result)
    return render_terminal(result)