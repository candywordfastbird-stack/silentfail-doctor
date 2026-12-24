"""Command line interface for SilentFail Doctor."""

from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .models import Format, Severity
from .reporters import render
from .scanner import run_doctor, run_probe, run_verify

app = typer.Typer(
    name="silentfail-doctor",
    help="Diagnose automations and AI agents that keep running but stop producing useful output.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"silentfail-doctor {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    version: bool = typer.Option(
        None,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """SilentFail Doctor entry point."""
    return None


def _missing_path(error: FileNotFoundError) -> None:
    typer.echo(f"错误：{error}", err=True)
    raise typer.Exit(code=10)


@app.command()
def doctor(
    project: str = typer.Argument(".", help="项目根目录路径"),
    config: Optional[str] = typer.Option(None, "--config", help="指定配置文件路径"),
    logs: Optional[str] = typer.Option(None, "--logs", help="指定日志目录或文件"),
    fmt: Format = typer.Option(
        Format.terminal,
        "--format",
        help="输出格式: terminal|json|markdown|sarif",
    ),
    output: Optional[str] = typer.Option(None, "--output", help="输出文件路径"),
    min_severity: Severity = typer.Option(
        Severity.high,
        "--min-severity",
        help="达到此级别的 finding 才会导致非零退出码（CI 用）",
    ),
    apply: bool = typer.Option(False, "--apply", help="应用修复建议（默认不修改任何文件）"),
) -> None:
    """扫描项目并输出诊断报告。"""
    if apply:
        typer.echo("注意：--apply 尚未实现，本版本仍为只读模式。", err=True)
    try:
        result, exit_code = run_doctor(
            project=project,
            config=config,
            logs=logs,
            min_severity=min_severity.value,
        )
    except FileNotFoundError as exc:
        _missing_path(exc)
        return
    content = render(result, fmt)
    if output:
        from pathlib import Path

        Path(output).write_text(content, encoding="utf-8")
        typer.echo(f"报告已写入 {output}")
    else:
        typer.echo(content)
    raise typer.Exit(code=exit_code)


@app.command()
def verify(
    project: str = typer.Argument(".", help="项目根目录路径"),
    config: Optional[str] = typer.Option(None, "--config", help="指定配置文件路径"),
) -> None:
    """只检查配置语法和静态问题，不执行外部命令。"""
    try:
        result, exit_code = run_verify(project=project, config=config)
    except FileNotFoundError as exc:
        _missing_path(exc)
        return
    if result.findings:
        table = Table(title="配置验证问题")
        table.add_column("级别")
        table.add_column("ID")
        table.add_column("说明")
        for finding in result.findings:
            table.add_row(finding.severity.value, finding.id, finding.title)
        console.print(table)
        raise typer.Exit(code=exit_code)
    typer.echo("配置验证通过，未发现静态问题。")


@app.command()
def probe(
    project: str = typer.Argument(".", help="项目根目录路径"),
    command: str = typer.Option(..., "--command", help="要执行的预演命令"),
    state_paths: list[str] = typer.Option(  # noqa: B008
        [],
        "--state-path",
        help="需要比对哈希的状态文件路径，可重复",
    ),
    fmt: str = typer.Option("terminal", "--format", help="输出格式"),
) -> None:
    """执行用户提供的预演命令，并检查状态文件是否被修改。"""
    import json

    try:
        payload, exit_code = run_probe(project, command, state_paths)
    except FileNotFoundError as exc:
        _missing_path(exc)
        return
    if fmt == "json":
        typer.echo(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        typer.echo(f"执行：{command}")
        typer.echo(f"退出码：{payload['return_code']}")
        if payload["changed"]:
            typer.echo(f"⚠️ 状态文件在预演后发生变化：{', '.join(payload['changed'])}")
        else:
            typer.echo("状态文件未发生变化，预演看起来是安全的。")
        if payload["stderr"]:
            typer.echo("stderr:\n" + payload["stderr"])
    raise typer.Exit(code=exit_code)


@app.command(name="rules-list")
def rules_list() -> None:
    """列出所有可用规则。"""
    from .rules import rule_catalog

    table = Table(title="可用规则")
    table.add_column("ID")
    table.add_column("标题")
    table.add_column("函数")
    for entry in rule_catalog():
        table.add_row(entry["id"], entry["title"], entry["function"])
    console.print(table)


@app.command(name="rules-explain")
def rules_explain(
    rule_id: str = typer.Argument(..., help="规则 ID"),
) -> None:
    """解释某条规则的用途。"""
    from .rules import explain_rule

    entry = explain_rule(rule_id)
    if entry is None:
        typer.echo(f"未找到规则 {rule_id}", err=True)
        raise typer.Exit(code=10)
    typer.echo(f"{entry['id']} {entry['title']}")
    typer.echo(f"函数: {entry['function']}")
    if entry["doc"]:
        typer.echo("\n" + entry["doc"])


__all__ = ["app", "doctor", "verify", "probe", "rules_list", "rules_explain"]