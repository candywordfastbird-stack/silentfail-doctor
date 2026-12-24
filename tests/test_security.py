"""Security tests: secrets never leak, defaults are safe."""

from __future__ import annotations

from pathlib import Path

from silentfail_doctor.privacy import (
    REDACTED,
    is_secret_field_name,
    looks_like_secret_value,
    redact_config,
    redact_text,
)


def test_secret_field_name_detection() -> None:
    assert is_secret_field_name("API_KEY")
    assert is_secret_field_name("my_token")
    assert is_secret_field_name("auth")
    assert not is_secret_field_name("topic")


def test_secret_value_pattern_detection() -> None:
    assert looks_like_secret_value("AKIAIOSFODNN7EXAMPLE")
    assert looks_like_secret_value("ghp_abcdefghijklmnopqrstuvwxyz123456")
    assert looks_like_secret_value("sk-proj-1234567890abcdef")
    assert not looks_like_secret_value("normal text")


def test_redact_text_replaces_secret() -> None:
    text = "key=ghp_abcdefghijklmnopqrstuvwxyz123456"
    redacted = redact_text(text)
    assert REDACTED in redacted
    assert "ghp_" not in redacted


def test_redact_config_replaces_secret_value() -> None:
    redacted, secrets = redact_config({"API_KEY": "sk-1234567890abcdef", "topic": "news"})
    assert redacted["API_KEY"] == REDACTED
    assert redacted["topic"] == "news"
    assert "API_KEY" in secrets


def test_redact_config_keeps_structure() -> None:
    redacted, _ = redact_config({"a": {"b": "value"}})
    assert redacted == {"a": {"b": "value"}}


def test_plural_secret_field_names_are_redacted() -> None:
    """api_keys / tokens / passwords / credentials / secrets must all be caught."""
    redacted, secrets = redact_config({
        "api_keys": ["plainvalue123"],
        "tokens": {"a": "plainvalue456"},
        "passwords": ["hunter2"],
        "credentials": {"user": "alice", "pass": "secret123"},
        "secrets": ["abcdef"],
        "topic": "news",
    })
    flat = str(redacted)
    for secret in ("plainvalue123", "plainvalue456", "hunter2", "secret123", "abcdef"):
        assert secret not in flat, f"secret value leaked: {secret}"
    assert redacted["topic"] == "news"
    assert "api_keys" in secrets
    assert "tokens" in secrets


def test_nested_secret_values_are_redacted() -> None:
    redacted, _ = redact_config({"nested": {"db": {"passwords": ["p1"]}}})
    assert redacted == {"nested": {"db": {"passwords": ["***REDACTED***"]}}}


def test_log_line_secrets_are_redacted_at_parse_time() -> None:
    """A token in a log line must never reach the rule engine verbatim."""
    from silentfail_doctor.collectors import parse_log_file

    events = parse_log_file(_write_tmp_log(
        "2026-12-23T08:00:04 [send] webhook 返回 401 "
        "url=https://hooks.example.com/services/T000/B000?token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    ))
    assert events, "a log line with a token must still parse"
    assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" not in events[0].message
    assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" not in events[0].raw


def test_report_never_contains_log_secrets(tmp_path: object) -> None:
    """End-to-end: a GitHub PAT in a log file must not appear in any report format."""
    from pathlib import Path

    from typer.testing import CliRunner

    from silentfail_doctor.cli import app

    runner = CliRunner()
    log = Path(tmp_path) / "run.log"  # type: ignore[arg-type]
    log.write_text("\n".join([
        "2026-12-23T08:00:01 [fetch] 抓到 40 条",
        "2026-12-23T08:00:02 [generate] 生成 8 条",
        "2026-12-23T08:00:03 [send] 发送 0 条",
        "2026-12-23T08:00:04 [send] webhook 返回 401 "
        "url=https://hooks.example.com/services/T000/B000?token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    ]), encoding="utf-8")
    token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    for fmt in ("json", "markdown", "sarif"):
        result = runner.invoke(app, ["doctor", str(tmp_path), "--format", fmt])
        assert token not in (result.output or ""), f"token leaked in {fmt} report"


def _write_tmp_log(content: str) -> Path:
    import tempfile

    path = Path(tempfile.mktemp(suffix=".log"))
    path.write_text(content, encoding="utf-8")
    return path