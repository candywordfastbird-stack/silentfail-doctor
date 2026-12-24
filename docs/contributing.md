# Contributing

Thanks for considering a contribution. The project is small on purpose, so
rules and fixtures are the main thing people can add.

## Reporting issues

Use the issue templates. For bug reports include:

- The command you ran.
- The project structure or a minimal reproduction.
- The output you got.
- What you expected.

For false positives, include the finding ID and explain why it does not apply.

## Adding a rule

1. Create a function `rule_xxx(context: RuleContext) -> list[Finding]` in
   `src/silentfail_doctor/rules/__init__.py`.
2. Add it to the `ALL_RULES` list.
3. Add at least one positive, one negative, and one boundary test in
   `tests/unit/test_rules.py`.
4. Add a fixture under `fixtures/` if the rule needs sample input.
5. Update `docs/architecture.md` if the rule contract changes.

## Adding a fixture

Fixtures live under `fixtures/<category>/`. Each fixture should be small,
readable, and free of secrets. Name files with a short case id and a `bad` or
`good` suffix so tests can find them easily.

## Running tests

```bash
pip install -e .[dev]
pytest
```

All tests must pass before a pull request is merged.