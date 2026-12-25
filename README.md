# SilentFail Doctor

[![Build status](https://github.com/candywordfastbird-stack/silentfail-doctor/actions/workflows/silentfail-doctor.yml/badge.svg)](https://github.com/candywordfastbird-stack/silentfail-doctor/actions)
[![Version](https://img.shields.io/badge/version-0.2.0-blue.svg)](https://github.com/candywordfastbird-stack/silentfail-doctor/releases)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-139-passing-brightgreen.svg)](https://github.com/candywordfastbird-stack/silentfail-doctor/actions)
[![MCP](https://img.shields.io/badge/mcp-server-stdio-blue.svg)](docs/mcp-server.md)

> Your automation is alive, but your output is dead.

## Why this exists

You wrote a script that fetches, filters, generates, and pushes. It runs every night at 3 AM.
The logs look fine. No exceptions. Exit code 0. But for three weeks in a row, nothing arrives
on the other side.

This is a silent failure. The program is alive, the output is dead, and the usual
observability stack has nothing to say about it because there is no error to catch.

SilentFail Doctor is a read-only diagnostic tool for this gap. It reads configuration, logs,
and state files, then applies deterministic rules that look for the specific ways output can
silently stop flowing. Every conclusion carries evidence, so a finding can be checked by a
person or consumed by an AI agent without trusting an opaque score.

## What v0.2 includes

The v0.2 line packages the complete developer workflow around the diagnostic engine:

- **Eight deterministic rules** for configuration drift, zero output, state side effects,
  delivery failures, and malformed configuration.
- **A CLI** with `doctor`, `verify`, `probe`, `rules-list`, and `rules-explain` commands.
- **Four report formats**: terminal, JSON, Markdown, and SARIF 2.1.0.
- **A stdio MCP server** with five tools for AI agents, including an explicit authorization
  boundary around command execution.
- **A reusable GitHub Action** that uploads SARIF to Code Scanning and can comment on pull requests.
- **Privacy-first collection** with secret redaction, path normalization, no network access,
  and bounded file reads.
- **68 de-identified fixtures and 139 regression tests** covering rule behavior, security,
  CLI integration, SARIF, Action manifests, and MCP handshakes.

The scanner does not require an LLM. Rule decisions are deterministic. An LLM can explain a
finding after the scan, but it is not part of the decision path.

## Quick start

### Install from this repository

```bash
python -m pip install "git+https://github.com/candywordfastbird-stack/silentfail-doctor.git"
silentfail-doctor doctor ./my-project
```

### Install for local development

```bash
git clone https://github.com/candywordfastbird-stack/silentfail-doctor.git
cd silentfail-doctor
python -m pip install -e ".[dev]"
python -m pytest -q
```

### Run without installing the package

```bash
python -m pip install -e .
python -m silentfail_doctor.cli doctor ./my-project
```

## See it catch a real silent failure

The repository includes an offline, de-identified demo of a personal AI news digest.
It fetches 42 articles, parses them successfully, then drops all of them because the
configured topic terms and required filters have no overlap. The job exits cleanly, but
nothing reaches the user's WeChat channel.

```bash
silentfail-doctor doctor examples/ai-news-digest \
  --config examples/ai-news-digest/config.yaml \
  --logs examples/ai-news-digest/logs/run.log \
  --format terminal
```

The command exits with code `2` and reports both the configuration root cause and the
zero-output runtime symptom:

```text
状态：silent-failure

[HIGH] CONFIG-001 查询词和过滤词没有有效交集
  证据：queries 3 条，命中过滤词 0 条
  证据：filters 2 条，命中查询词 0 条
  影响：抓到的内容可能在过滤层被全部丢弃，表现为程序在跑但一条都不推。

[HIGH] RUNTIME-001 抓取有数据但最终零产出
  证据：总输入: 84
  证据：总输出: 0
  证据：阶段 filter: 输入 0 输出 0 丢弃 42
  影响：上游有内容，但结果在某一层被全部丢弃，最终不会形成任何推送。
```

This demo is offline. It contains no real endpoint, credential, or network call.
See [examples/ai-news-digest/README.md](examples/ai-news-digest/README.md) for the
full diagnosis and JSON/Markdown report commands.

## CLI commands

```bash
# Full read-only scan. The default output is terminal.
silentfail-doctor doctor ./my-project

# Scan one configuration file or a specific log path.
silentfail-doctor doctor ./my-project --config config.yaml
silentfail-doctor doctor ./my-project --logs ./logs --format markdown --output report.md

# Generate machine-readable reports.
silentfail-doctor doctor ./my-project --format json --output report.json
silentfail-doctor doctor ./my-project --format sarif --output report.sarif

# Check configuration only. Logs and state files are not analysed.
silentfail-doctor verify ./my-project

# Run an explicitly supplied dry-run command and compare state file hashes.
silentfail-doctor probe ./my-project \
  --command "python main.py --dry-run" \
  --state-path state/cursor.json \
  --state-path state/dedup.json \
  --format json

# Inspect the built-in rule catalog.
silentfail-doctor rules-list
silentfail-doctor rules-explain CONFIG-001

# Show the installed version.
silentfail-doctor --version
```

`doctor` and `verify` never execute project commands. `probe` is the only command that runs
a user-supplied command, and it has a bounded timeout. Remediation suggestions are report-only
in v0.2; `--apply` does not silently modify files.

## Built-in rules

| ID | Family | Detects |
|---|---|---|
| `CONFIG-001` | Configuration coupling | Query keywords and filter rules have no effective intersection, so fetched items are silently dropped. |
| `CONFIG-002` | Vocabulary drift | Hardcoded vocabulary or baseline terms have drifted away from the configured topic. |
| `CONFIG-003` | Threshold feasibility | A configured threshold cannot be reached by the observed historical values. |
| `CONFIG-004` | Silent fallback | Configuration keys appear unused, or code reads keys that are not declared, which can trigger defaults. |
| `CONFIG-005` | Parse precondition | A JSON, YAML, or TOML configuration file cannot be parsed. The scan reports a finding instead of crashing. |
| `RUNTIME-001` | Runtime output | The pipeline receives data but ends with zero useful output. |
| `STATE-001` | State safety | A preview or dry-run action changes cursor, deduplication, send, or other persistent state. |
| `DELIVERY-001` | Delivery chain | Results are generated but the send or push stage fails, reports zero delivery, or has no successful hand-off. |

Each finding includes a severity, confidence, evidence, location, impact description, and
remediation references. Severity is not guessed from a black-box model. The rule author sets
the baseline severity and the engine adjusts only for the amount of supporting evidence.

## Supported inputs and safety limits

The collectors understand these file types by default:

| Input | Extensions | Purpose |
|---|---|---|
| Configuration | `.json`, `.yaml`, `.yml`, `.toml`, `.ini`, `.env` | Parse settings, keywords, thresholds, and declared keys. |
| Logs | `.log`, `.txt`, `.jsonl` | Extract stages, counts, errors, and delivery events. |
| State | `.json`, `.db`, `.sqlite`, `.sqlite3`, `.yaml`, `.yml` | Summarize state files and compare hashes during `probe`. |

To keep a scan predictable, the default bounds are 500 files, 2 MiB per configuration file,
10 MiB per log file, and 50 MiB per state file. Common generated directories such as `.git`,
`node_modules`, virtual environments, build output, and pytest caches are skipped.

## Output formats

```bash
silentfail-doctor doctor ./my-project --format terminal
silentfail-doctor doctor ./my-project --format json --output report.json
silentfail-doctor doctor ./my-project --format markdown --output report.md
silentfail-doctor doctor ./my-project --format sarif --output report.sarif
```

The JSON and Markdown reports include the evidence chain and redaction metadata. SARIF uses
repository-relative URIs where possible and deduplicates rule descriptors so the result can be
uploaded to GitHub Code Scanning.

## Exit codes

| Exit code | Meaning |
|---:|---|
| 0 | No findings above the `--min-severity` threshold. |
| 1 | Low or medium findings. |
| 2 | High findings. |
| 3 | Critical findings. |
| 10 | A configuration file could not be parsed (`CONFIG-005`). |
| 11 | Reserved for insufficient read permissions. |
| 12 | The `probe` command exited non-zero and no state file changed. |

Exit code 10 takes priority over severity-based codes. An unparseable configuration means the
findings below it may have been computed from defaults, so the scan is reported as a precondition
failure rather than an ordinary severity failure.

## Safety and privacy defaults

- Read-only by default.
- No network access from the scanner.
- No file writes from `doctor` or `verify`.
- Secret-like fields and log values are redacted before they reach reports.
- Probe paths outside the project are reduced to safe relative names.
- The only command-execution path is `probe`, and it requires an explicit command.
- Remediation is never applied without an explicit user action. v0.2 only generates suggestions.

See [docs/security.md](docs/security.md) for the threat model and privacy boundary.

## MCP Server

A stdio MCP server lets AI agents diagnose a project inside their own workflow. It exposes five
tools:

| Tool | Purpose | Executes commands |
|---|---|---|
| `sfd_doctor` | Run a full diagnostic scan and return the report. | No |
| `sfd_verify` | Run configuration-only static checks. | No |
| `sfd_rules_list` | List the built-in rule catalog. | No |
| `sfd_rules_explain` | Explain a rule by finding ID. | No |
| `sfd_probe` | Run a user-supplied probe and compare state hashes. | Yes, authorization required |

```bash
silentfail-doctor-mcp --mcp
```

The first four tools are read-only. `sfd_probe` is denied unless the MCP server is started with
an explicit `--grant sfd_probe` authorization. See [docs/mcp-server.md](docs/mcp-server.md).

## GitHub Action

A reusable composite action lives at `.github/actions/silentfail-doctor/action.yml`.
It runs the scanner on push or pull request, uploads a SARIF report to
[GitHub Code Scanning](https://docs.github.com/en/code-security/code-scanning),
and can post a summary comment on the PR.

```yaml
- uses: ./.github/actions/silentfail-doctor
  with:
    project: .
    format: sarif
    min-severity: high
    upload-sarif: true
    comment-pr: true
```

The action keeps the diagnostic report available even when findings make the job fail. See
[docs/github-action.md](docs/github-action.md) for permissions, inputs, and exit-code sequencing.

## Test fixtures and quality gates

The repository ships one `.expect.json` file per fixture. The expectation file is the source of
truth: the regression runner loads it, runs every rule, and asserts that actual finding IDs and
severity values match.

```bash
python -m pytest -q
```

The set contains **68 cases across 7 fixture families**. `CONFIG-005` is covered by malformed
configuration regression tests rather than a separate fixture family.

| Family | Cases | Rule |
|---|---:|---|
| config-coupling | 16 | CONFIG-001 query-filter disjoint |
| hardcoded-vocabulary | 12 | CONFIG-002 vocabulary drift |
| zero-output | 10 | RUNTIME-001 zero output |
| delivery-failure | 10 | DELIVERY-001 send chain |
| dry-run-side-effect | 8 | STATE-001 dry-run side effect |
| threshold | 6 | CONFIG-003 unreachable threshold |
| config-fallback | 6 | CONFIG-004 silent fallback |

Regenerate generated cases without touching hand-written cases:

```bash
python fixtures/_generate.py
```

## Documentation

- [Architecture](docs/architecture.md)
- [Security policy](docs/security.md)
- [GitHub Action guide](docs/github-action.md)
- [MCP Server guide](docs/mcp-server.md)
- [Contributing](docs/contributing.md)
- [Code audit and remediation record](docs/code-audit-2026-12-23.md)

## License

MIT
