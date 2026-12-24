# Security policy

SilentFail Doctor is designed to be safe to run on any local project.

## Defaults

| Behavior | Default |
|---|---|
| Network access | disabled |
| File writes | disabled |
| Configuration modification | disabled |
| Command execution | disabled, except `probe` with an explicit user command |
| Secret value output | never |

## Secret handling

The tool detects secret-like field names and value patterns. When a secret is
found, the value is replaced with `***REDACTED***` before it reaches any report.
What is preserved is whether the field exists, whether its reference resolves,
and whether the configuration is missing it.

## Remediation safety

Remediation suggestions are generated but never applied by default. Applying a
suggestion requires an explicit `--apply` flag, and only suggestions that declare
`can_auto_apply: true` are eligible.

## Probe safety

The `probe` command runs a user-provided shell command. It is the only command
that can execute code, and it only compares state file hashes before and after.
It never deletes or restores files on its own.