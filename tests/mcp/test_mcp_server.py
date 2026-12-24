"""End-to-end tests for the MCP server.

The server speaks JSON-RPC 2.0 over newline-delimited stdio. We drive the real
entry point as a subprocess so the test exercises the actual handshake, tool
listing and tool invocation, not just the handler functions in isolation.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES = ROOT / "fixtures"
PY = sys.executable


def _start_server(extra_args: list[str] | None = None) -> subprocess.Popen:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.Popen(
        [PY, "-m", "silentfail_doctor.mcp_server", "--mcp", *(extra_args or [])],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
        bufsize=1,
    )
    return proc


def _rpc(proc: subprocess.Popen, message: dict[str, object]) -> dict[str, object]:
    proc.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("server closed stdout; stderr: " + proc.stderr.read())
    return json.loads(line)


def _wait(proc: subprocess.Popen, timeout: float = 10.0) -> None:
    # Give the server a moment to start; it should already be reading.
    time.sleep(0.2)
    if proc.poll() is not None:
        raise RuntimeError("server exited early: " + proc.stderr.read())


@pytest.fixture()
def server() -> subprocess.Popen:
    proc = _start_server()
    _wait(proc)
    yield proc
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def test_initialize_reports_server_info(server: subprocess.Popen) -> None:
    response = _rpc(server, {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2024-11-05"},
    })
    assert response["jsonrpc"] == "2.0"
    info = response["result"]["serverInfo"]
    assert info["name"] == "silentfail-doctor"
    assert info["version"]
    assert response["result"]["capabilities"]["tools"] == {}


def test_tools_list_exposes_all_tools(server: subprocess.Popen) -> None:
    _rpc(server, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    response = _rpc(server, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = [tool["name"] for tool in response["result"]["tools"]]
    assert names == ["sfd_doctor", "sfd_verify", "sfd_rules_list", "sfd_rules_explain", "sfd_probe"]
    doctor = next(t for t in response["result"]["tools"] if t["name"] == "sfd_doctor")
    assert doctor["inputSchema"]["properties"]["format"]["default"] == "json"


def test_doctor_finds_silent_failure_on_bad_fixture(server: subprocess.Popen, tmp_path: Path) -> None:
    _rpc(server, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    response = _rpc(server, {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "sfd_doctor",
            "arguments": {
                "project": str(tmp_path),
                "config": str(FIXTURES / "config-coupling" / "case-001-bad.json"),
                "format": "json",
                "min_severity": "high",
            },
        },
    })
    result = response["result"]
    assert result["isError"] is False
    payload = json.loads(result["content"][0]["text"])
    assert payload["exit_code"] == 2
    assert any(f["id"] == "CONFIG-001" for f in payload["findings"])


def test_doctor_reports_healthy_on_good_fixture(server: subprocess.Popen, tmp_path: Path) -> None:
    _rpc(server, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    response = _rpc(server, {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "sfd_doctor",
            "arguments": {
                "project": str(tmp_path),
                "config": str(FIXTURES / "config-coupling" / "case-001-good.json"),
                "format": "json",
                "min_severity": "high",
            },
        },
    })
    payload = json.loads(response["result"]["content"][0]["text"])
    assert payload["exit_code"] == 0
    assert payload["findings"] == []


def test_rules_list_returns_known_rules(server: subprocess.Popen) -> None:
    _rpc(server, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    response = _rpc(server, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "sfd_rules_list", "arguments": {}}})
    payload = json.loads(response["result"]["content"][0]["text"])
    ids = [r["id"] for r in payload["rules"]]
    assert "CONFIG-001" in ids
    assert "RUNTIME-001" in ids
    assert "STATE-001" in ids


def test_probe_is_blocked_without_explicit_grant() -> None:
    proc = _start_server()
    _wait(proc)
    try:
        _rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        response = _rpc(proc, {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "sfd_probe",
                "arguments": {
                    "project": str(ROOT),
                    "command": "echo hi",
                    "state_paths": ["fixtures/config-coupling/case-001-bad.json"],
                },
            },
        })
        assert response["result"]["isError"] is True
        assert "授权" in response["result"]["content"][0]["text"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_probe_runs_when_granted(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text("{}", encoding="utf-8")
    proc = _start_server(["--grant", "sfd_probe"])
    _wait(proc)
    try:
        _rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        response = _rpc(proc, {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "sfd_probe",
                "arguments": {
                    "project": str(tmp_path),
                    "command": "python -c \"import json; open('state.json','w').write('{}')\"",
                    "state_paths": [str(state)],
                },
            },
        })
        payload = json.loads(response["result"]["content"][0]["text"])
        assert payload["safe"] is True
        assert payload["exit_code"] == 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_unknown_tool_is_rejected(server: subprocess.Popen) -> None:
    _rpc(server, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    response = _rpc(server, {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "does_not_exist", "arguments": {}},
    })
    assert response["result"]["isError"] is True
    assert "未知工具" in response["result"]["content"][0]["text"]