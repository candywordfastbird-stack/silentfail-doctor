"""GitHub integration helpers.

These functions are kept pure and dependency-free so they can be unit-tested
without the GitHub Actions runtime, and reused by the composite action's
inline scripts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def comment_markdown(sarif_path: str | Path) -> str:
    """Render a compact PR comment from a SARIF report.

    The SARIF is produced by ``silentfail-doctor doctor --format sarif``. The
    comment summarises the first few results and points at Code Scanning for
    the rest, so it stays short enough to fit in a GitHub comment.
    """
    path = Path(sarif_path)
    if not path.exists():
        return "## SilentFail Doctor\n\n未找到 SARIF 报告，未执行扫描。"

    try:
        sarif = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return "## SilentFail Doctor\n\nSARIF 报告无法解析。"

    runs = sarif.get("runs") or []
    results: list[Any] = []
    for run in runs:
        results.extend(run.get("results") or [])

    if not results:
        return "## SilentFail Doctor\n\n未发现静默故障，配置看起来是健康的。"

    lines = ["## SilentFail Doctor", "", f"发现 {len(results)} 个可能的静默故障：", ""]
    for result in results[:15]:
        rule = result.get("ruleId", "unknown")
        level = result.get("level", "warning")
        message = (result.get("message") or {}).get("text", "")
        locations = result.get("locations") or []
        uri = ""
        if locations:
            uri = (
                locations[0]
                .get("physicalLocation", {})
                .get("artifactLocation", {})
                .get("uri", "")
            )
        line = f"- **[{level}]** `{rule}` — {message}"
        if uri:
            line += f" (`{uri}`)"
        lines.append(line)

    if len(results) > 15:
        lines.append(f"- …以及另外 {len(results) - 15} 项，详见 Code Scanning或运行 `silentfail-doctor doctor .`。")

    lines += ["", "完整报告已上传至 GitHub Code Scanning。"]
    return "\n".join(lines)


def load_action_manifest(path: str | Path = "action.yml") -> dict[str, Any]:
    """Load and validate the composite action manifest.

    Returns the parsed YAML as a dict. Raises if the file is missing or the
    manifest does not look like a composite action.
    """
    import yaml

    manifest_path = Path(path)
    if not manifest_path.exists():
        raise FileNotFoundError(f"action manifest not found: {path}")

    data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("action manifest must be a mapping")
    if data.get("runs", {}).get("using") != "composite":
        raise ValueError("action manifest must be a composite action")
    return data


__all__ = ["comment_markdown", "load_action_manifest"]