# Architecture

SilentFail Doctor is organized as a small, deterministic rule engine with thin
adapters on top. The core never guesses: every finding carries evidence, and
every score can be recomputed from the evidence alone.

## Module map

```
silentfail_doctor/
├── cli.py            # Typer commands and exit codes
├── models.py         # Canonical types shared by every layer
├── collectors/       # Read-only file, log, and state parsing
├── rules/            # Deterministic diagnostic rules
├── scoring/          # Severity and confidence math
├── remediation/      # Suggestion generation, never auto-applied
├── reporters/        # terminal / json / markdown / sarif
└── privacy/          # Secret detection and redaction
```

## Data flow

1. CLI parses arguments and chooses a project root.
2. Collectors walk the project and produce `ConfigFile`, `LogEvent`, and state summaries.
3. A `RuleContext` bundles everything and passes it to the rule engine.
4. Each rule returns `Finding` objects with evidence.
5. Scoring recomputes severity and confidence from evidence.
6. Remediation turns findings into human-readable suggestions.
7. Reporters render the final `ScanResult` in the requested format.

## Rule contract

Every rule is a function with the signature:

```python
def rule_xxx(context: RuleContext) -> list[Finding]:
```

Rules must:

- Be deterministic.
- Attach at least one `Evidence` item per finding.
- Decline silently when there is not enough input.
- Never modify the user's files or state.

## Scoring formula

```
score = base * 0.5 + impact * evidence * recurrence * blast * 0.5
confidence = 0.45 * rule_confidence + 0.30 * evidence_factor + 0.25 * baseline_strength
```

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | No high or critical findings |
| 1 | Low or medium findings |
| 2 | High findings |
| 3 | Critical findings or security block |
| 10 | Input or configuration cannot be parsed |
| 11 | Insufficient read permissions |
| 12 | User-provided probe command failed |