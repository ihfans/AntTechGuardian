# ADR-0033: Exit codes of the command line

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Scripts and CI jobs decide by the exit code of `antguard` whether a build may go on. Three answers must stay apart: the policy failed, the command was called wrongly, and the result is not complete. The last one is easy to lose, because a scan that could not read a file or has no database looks like a scan without findings. Some cases have a convention elsewhere that contradicts this, for example status 130 after Ctrl+C, or status 0 and a help text when no command is given.

## Decision

1. **Four codes.** `0`: the run completed and no policy failed. `1`: a policy failed. `2`: wrong flag, argument, command or configuration. `3`: the result cannot be trusted as complete. The meaning of a code never changes.
2. **Priority.** When several conditions apply, `2` wins over `3`, `3` over `1`, `1` over `0`. A policy failure never hides that something was not checked.
3. **Reasons.** Every code other than `0` comes from a reason with a stable name (`POLICY_FAIL`, `PARSE_ERROR`, `DB_STALE` and others). `internal/domain/exit.go` holds the only table from reason to code; the command line documentation lists it, and a test compares the two. JSON reports list all reasons in `exit.reasons`, also those that did not decide the code. New reasons may be added, existing ones keep their code. A reason that is not in the table counts as `3`.
4. **Interruption is `3`.** The first Ctrl+C (SIGINT) or SIGTERM cancels the command, which ends with `INTERRUPTED`. A command that returns without an error after the signal is still reported as interrupted. A command that ends with an error that has a reason of its own keeps that reason. A second signal is left to the operating system, so the shell shows its own status, usually 130.
5. **An error without a reason is `3`** (`INTERNAL_ERROR`), for example a report that cannot be written.
6. **An invalid configuration is `2`** (`CONFIG_INVALID`), for every command, also when the file named with `--config` does not exist. An invalid policy section is different: it is `3` (`POLICY_INVALID`) and stops only commands that need the policy ([ADR-0026](0026-built-in-policy.md)).
7. **No command is `2`** (`USAGE_ERROR`), with the usage text on standard error. A script that builds its command line from an empty variable fails instead of passing. `antguard --help` and `antguard --version` are `0`.

## Consequences

- A gate needs only "zero or not". Scripts that want to tell a policy failure from an incomplete run compare with `1` and `3`.
- With code `3` a policy can have failed as well. The JSON report shows both.
- A command that stops before its report is complete (interrupted, unreadable database, invalid policy, usage error) writes nothing to standard output, also with `--output json`. The reason is then only on standard error, as text, and readers of the JSON must check the exit code first.
- Tools that look for 130 to recognise Ctrl+C see `3`.
- A process ended by the operating system, for example when the reader of a pipe closes it, does not use these codes. Its status is not `0` either.

## Alternatives considered

- **130 for Ctrl+C.** The usual value in shells, but outside the documented set, and a gate that only knows `1` and `3` could treat it as something else. An interrupted scan is an incomplete scan.
- **`1` for every failure.** Simple, but a missing database would look like a policy decision, and the remedy is a different one.
- **A code per reason.** More detail than scripts need, and every new reason would be a change of the interface. The names in the JSON report give the detail.
- **`0` with the help text when no command is given.** Friendly for people, but a broken CI step would pass.
