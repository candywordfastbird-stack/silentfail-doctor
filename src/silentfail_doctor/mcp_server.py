"""MCP server for SilentFail Doctor.

Exposes the scanner as Model Context Protocol tools so that AI agents such as
Claude Code, Codex, OpenClaw and others can ask "why is my automation not
producing output?" without leaving their workflow.

Protocol: JSON-RPC 2.0 over newline-delimited stdio. The implementation uses
only the Python standard library, matching the project's zero-third-party-
dependency stance.

Run:

    python -m silentfail_doctor.mcp_server --mcp

The server imports the same scanner module as the CLI, so the behaviour is
identical and tested by the same fixture set.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import __version__
from .models import Severity
from .reporters import render
from .scanner import run_doctor, run_probe, run_verify

SERVER_NAME = "silentfail-doctor"
SERVER_VERSION = __version__

# Tools that are safe to call without confirmation: read-only, no network, no
# file writes. Everything else is gated behind an explicit opt-in.
READ_ONLY_TOOLS = {"sfd_doctor", "sfd_verify", "sfd_rules_list", "sfd_rules_explain"}
EXECUTING_TOOLS = {"sfd_probe"}


def _log(message: str) -> None:
    sys.stderr.write("[mcp] " + message + "\n")
    sys.stderr.flush()


def _send(obj: dict[str, Any]) -> None:
    # stdout carries JSON-RPC only; all diagnostics go to stderr.
    data = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def _text(content: str, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": content}], "isError": is_error}


def _json_result(payload: Any, is_error: bool = False) -> dict[str, Any]:
    return _text(json.dumps(payload, ensure_ascii=False, indent=2), is_error=is_error)


# ---------------------------------------------------------------------------
# Tool definitions
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "name": "sfd_doctor",
        "description": (
            "扫描项目并诊断静默故障：程序在跑但不产出结果。"
            " 适用场景：配置改动后不推送了、抓到内容但过滤后归零、"
            "生成了结果但没发出去、dry-run 误写了状态文件、"
            "阈值不可能达到、配置键名写错后静默回退默认值。"
            " 默认只读、不联网、不修改任何文件。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {
                    "type": "string",
                    "default": ".",
                    "description": "项目根目录路径，默认为当前目录。",
                },
                "config": {
                    "type": "string",
                    "description": "指定单个配置文件路径；为空则扫描项目下全部支持的配置文件。",
                },
                "logs": {
                    "type": "string",
                    "description": "指定日志目录或文件路径；为空则扫描项目下的日志文件。",
                },
                "format": {
                    "type": "string",
                    "enum": ["terminal", "json", "markdown", "sarif"],
                    "default": "json",
                    "description": "报告格式。sarif 可直接交给 GitHub Code Scanning。",
                },
                "min_severity": {
                    "type": "string",
                    "enum": [s.value for s in Severity],
                    "default": "high",
                    "description": "达到此级别的 finding 会让 exit_code 非零。",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "sfd_verify",
        "description": (
            "只做配置层面的静态检查（查询词与过滤词是否脱节、词表是否 drift、"
            "阈值是否不可能达到、键名是否未被读取），不分析日志、不执行任何命令。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "default": ".", "description": "项目根目录路径。"},
                "config": {"type": "string", "description": "指定单个配置文件路径。"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "sfd_rules_list",
        "description": "列出 SilentFail Doctor 当前内置的所有诊断规则及其 ID。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sfd_rules_explain",
        "description": "解释某条规则的用途、它能抓到什么静默故障，以及命中时的建议。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule_id": {"type": "string", "description": "规则 ID，例如 CONFIG-001。"},
            },
            "required": ["rule_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sfd_probe",
        "description": (
            "【会执行命令】运行用户提供的预演/试跑命令，并比对状态文件哈希，"
            "判断 dry-run 是否偷偷修改了持久化状态（光标、已发送记录、去重库等）。"
            " 这是唯一会执行外部命令的工具，默认不会被任何其他工具调用，"
            "必须由用户显式要求。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "default": ".", "description": "项目根目录路径。"},
                "command": {"type": "string", "description": "要执行的预演命令，例如 'python main.py --dry-run'。"},
                "state_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "需要比对哈希的状态文件路径，至少一个。",
                },
            },
            "required": ["command", "state_paths"],
            "additionalProperties": False,
        },
    },
]


# ---------------------------------------------------------------------------
# Tool handlers
# ---------------------------------------------------------------------------

def _handle_doctor(arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        result, exit_code = run_doctor(
            project=arguments.get("project", "."),
            config=arguments.get("config"),
            logs=arguments.get("logs"),
            min_severity=arguments.get("min_severity", "high"),
        )
    except FileNotFoundError as exc:
        return _json_result({"error": str(exc)}, is_error=True)
    except Exception as exc:  # pragma: no cover - defensive
        _log("doctor failed: " + str(exc))
        return _json_result({"error": "扫描失败: " + str(exc)}, is_error=True)

    fmt = arguments.get("format", "json")
    if fmt == "json":
        # JSON format already includes the exit code context; surface it.
        payload = json.loads(render(result, "json"))
        payload["exit_code"] = exit_code
        return _json_result(payload)
    return _text(render(result, fmt))


def _handle_verify(arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        result, exit_code = run_verify(
            project=arguments.get("project", "."),
            config=arguments.get("config"),
        )
    except FileNotFoundError as exc:
        return _json_result({"error": str(exc)}, is_error=True)
    except Exception as exc:  # pragma: no cover - defensive
        _log("verify failed: " + str(exc))
        return _json_result({"error": "验证失败: " + str(exc)}, is_error=True)

    payload = json.loads(render(result, "json"))
    payload["exit_code"] = exit_code
    return _json_result(payload)


def _handle_rules_list(_arguments: dict[str, Any]) -> dict[str, Any]:
    from .rules import rule_catalog

    rules = rule_catalog()
    return _json_result({"count": len(rules), "rules": rules})


def _handle_rules_explain(arguments: dict[str, Any]) -> dict[str, Any]:
    from .rules import explain_rule

    rule_id = arguments.get("rule_id") or ""
    entry = explain_rule(rule_id)
    if entry is None:
        return _json_result({"error": f"未找到规则 {rule_id}"}, is_error=True)
    return _json_result(entry)


def _handle_probe(arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        payload, exit_code = run_probe(
            project=arguments.get("project", "."),
            command=arguments["command"],
            state_paths=arguments["state_paths"],
        )
    except FileNotFoundError as exc:
        return _json_result({"error": str(exc)}, is_error=True)
    except Exception as exc:  # pragma: no cover - defensive
        _log("probe failed: " + str(exc))
        return _json_result({"error": "预演失败: " + str(exc)}, is_error=True)
    payload["exit_code"] = exit_code
    return _json_result(payload)


_HANDLERS = {
    "sfd_doctor": _handle_doctor,
    "sfd_verify": _handle_verify,
    "sfd_rules_list": _handle_rules_list,
    "sfd_rules_explain": _handle_rules_explain,
    "sfd_probe": _handle_probe,
}


# ---------------------------------------------------------------------------
# JSON-RPC loop
# ---------------------------------------------------------------------------

def _is_allowed(name: str, granted: set[str]) -> bool:
    """Tools that execute commands require an explicit grant list."""
    if name in READ_ONLY_TOOLS:
        return True
    if name in EXECUTING_TOOLS:
        return name in granted
    return False


def run_mcp(granted_tools: set[str] | None = None) -> None:
    """Run the stdio JSON-RPC loop until stdin closes."""
    granted = set(granted_tools or [])
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception as exc:
            _log("JSON 解析失败: " + str(exc))
            continue

        method = msg.get("method")
        mid = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            _send({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            })
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            _send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            if name not in _HANDLERS:
                _send({"jsonrpc": "2.0", "id": mid, "result": _text("未知工具: " + str(name), is_error=True)})
                continue
            if not _is_allowed(name, granted):
                _send({
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": _text(
                        f"工具 {name} 需要显式授权才能执行。请在 MCP 配置中授予该工具，"
                        "或在调用前确认你希望执行此操作。",
                        is_error=True,
                    ),
                })
                continue
            try:
                result = _HANDLERS[name](arguments)
            except Exception as exc:  # pragma: no cover - defensive
                _log(f"tool {name} raised: " + str(exc))
                result = _text("工具执行失败: " + str(exc), is_error=True)
            _send({"jsonrpc": "2.0", "id": mid, "result": result})
        else:
            if mid is not None:
                _send({"jsonrpc": "2.0", "id": mid, "result": {}})


def main() -> None:
    ap = argparse.ArgumentParser(description="SilentFail Doctor MCP server")
    ap.add_argument("--mcp", action="store_true", help="以 stdio MCP 服务器模式运行")
    ap.add_argument(
        "--grant",
        action="append",
        default=[],
        metavar="TOOL",
        help="显式授权执行的工具（如 sfd_probe）。可重复传多次。",
    )
    args = ap.parse_args()
    if args.mcp:
        run_mcp(granted_tools=set(args.grant))
    else:
        ap.print_help()
        raise SystemExit(10)


if __name__ == "__main__":
    main()