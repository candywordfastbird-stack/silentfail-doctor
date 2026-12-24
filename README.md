# SilentFail Doctor

[![Build status](https://github.com/candywordfastbird-stack/silentfail-doctor/actions/workflows/silentfail-doctor.yml/badge.svg)](https://github.com/candywordfastbird-stack/silentfail-doctor/actions)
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

SilentFail Doctor is a static diagnostic tool for exactly this gap. It reads your
configuration, your log files, and your state files, then applies a set of deterministic
rules that look for the specific ways output can silently stop flowing:

- Query keywords and filter rules that no longer intersect, so fetched results are
  dropped before you ever see them.
- Hardcoded vocabulary tables that have drifted away from the configured topic.
- Dry-run or preview actions that consume dedup, cursor, or send state.
- Results that are generated but never delivered because the channel, credentials,
  or retry logic fails.
- Thresholds that can never be reached, and configuration keys that silently fall
  back to defaults.

It is read-only by default. Every conclusion carries evidence. Remediation suggestions
are suggestions until you explicitly apply them.

## Quick start

```bash
pip install silentfail-doctor
silentfail-doctor doctor ./my-project
```

Or run it without installing:

```bash
pipx run silentfail-doctor doctor ./my-project
```

## Output formats

```bash
silentfail-doctor doctor ./my-project --format terminal
silentfail-doctor doctor ./my-project --format json --output report.json
silentfail-doctor doctor ./my-project --format markdown --output report.md
silentfail-doctor doctor ./my-project --format sarif --output report.sarif
```

## Exit codes

| Exit code | Meaning |
|---:|---|
| 0 | No findings above the `--min-severity` threshold |
| 1 | Low or medium findings |
| 2 | High findings |
| 3 | Critical findings |
| 10 | A configuration file could not be parsed (CONFIG-005) |
| 11 | Reserved: insufficient read permissions (not yet emitted) |
| 12 | The `probe` command exited non-zero and no state file changed |

Exit code 10 takes priority over 2/3: an unparseable config means the findings
below it may have been computed from defaults, so the scan is reported as a
precondition failure rather than a severity failure.

## Safety defaults

- Read-only by default.
- No network access by default.
- No file writes by default.
- Secret values are never read or emitted.
- Remediation is never applied without an explicit `--apply`.

## MCP Server

A stdio MCP server is included so AI agents can diagnose projects from inside
their own workflow. It exposes five tools: `sfd_doctor`, `sfd_verify`,
`sfd_rules_list`, `sfd_rules_explain`, and `sfd_probe`. The first four are
read-only; `sfd_probe` executes a user-supplied command and requires explicit
authorization.

```bash
silentfail-doctor-mcp --mcp
```

See [docs/mcp-server.md](docs/mcp-server.md) for the tool table, the
authorization model, and the local `~/.workbuddy/mcp.json` registration.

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

See [docs/github-action.md](docs/github-action.md) for the full input table and
how the exit code, SARIF upload and PR comment are sequenced so the report is
always available even when the build fails.

## Test fixtures

The repository ships a growing set of desensitised fixtures under `fixtures/`,
one `.expect.json` per case. The expectation file is the source of truth: the
regression runner in `tests/test_fixtures.py` loads it, runs every rule, and
asserts the actual findings match.

```bash
python -m pytest -q
```

The set contains **68 cases across 7 rule families**:

| Family | Cases | Rule |
|---|---:|---|
| config-coupling | 16 | CONFIG-001 query-filter disjoint |
| hardcoded-vocabulary | 12 | CONFIG-002 vocabulary drift |
| zero-output | 10 | RUNTIME-001 zero output |
| delivery-failure | 10 | DELIVERY-001 send chain |
| dry-run-side-effect | 8 | STATE-001 dry-run side effect |
| threshold | 6 | CONFIG-003 unreachable threshold |
| config-fallback | 6 | CONFIG-004 silent fallback |

Each family is organised as bad/good pairs plus edge cases. Regenerate the set
anytime without touching hand-written cases:

```bash
python fixtures/_generate.py
```

## License

MIT