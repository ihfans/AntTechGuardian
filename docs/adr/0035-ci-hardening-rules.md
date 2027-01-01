<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0035: Hardening rules for GitHub Actions

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

`antguard scan` lists the actions that workflows use ([ADR-0030](0030-github-actions-references.md)) and compares them with advisories ([ADR-0038](0038-github-actions-advisories.md)). Most attacks on pipelines need no vulnerable action: a tag is moved, a privileged workflow builds the code of a stranger, or the title of an issue ends up in a shell script. These weaknesses are in the workflow file itself.

What the file shows is often not enough for a verdict. A condition may keep strangers out, a setting of the repository decides the default permissions, and only the network knows whether a commit belongs to a repository or to a fork of it.

## Decision

1. **Five rules** with fixed identifiers, recorded as model `ci-hardening/v1`:

   | Rule | Reports | Level |
   | --- | --- | --- |
   | `AG-CI-001` | An action or reusable workflow that is not pinned to a full commit SHA | medium; low for `actions/*` and `github/*` |
   | `AG-CI-002` | An action with an advisory | No findings of its own, see 3 |
   | `AG-CI-003` | `pull_request_target` or `workflow_run` that checks out the code of a pull request in a job with a secret or a writable token | high when a later step runs it; medium when that or the access of outsiders is not certain; low when the named release of `actions/checkout` refuses forks |
   | `AG-CI-004` | `permissions` not set, or `write-all` | medium for `write-all` and for `pull_request_target` without the key; otherwise low |
   | `AG-CI-005` | An expression with text of an outsider in `run` or in the script of `actions/github-script` | high; medium when something may prevent it |

2. **Certain and possible.** Every evidence item has the fact `certainty`. `possible` has a lower level and a `reason`, such as `guarded` or `fork_runs_have_no_secrets`. The default policy fails on high, so only what the file fully shows fails a scan.
3. **Advisories are not matched twice.** An affected version is already a vulnerability finding. `AG-CI-002` only lists the uses whose action has advisories while the version is not known. As decided in ADR-0038, they do not change the exit code.
4. **What is not checked is listed** under `ci_hardening.not_checked` with rule, reason and place, among others: whether a pinned commit comes from a fork (impostor commit), values from other steps, and code passed to other files. Nothing there is a pass, and it does not change the exit code.
5. **Conditions are evaluated for an outsider.** For each trigger, `if` is evaluated as if somebody without write access caused the event. A job that certainly does not run for them is not reported. A comparison with the actor, a label, an environment or an earlier permission check makes the finding `possible`, because the file does not show whether the check is sufficient. A check in a job that this one needs only counts when the condition of this job waits for its result, and for `AG-CI-005` the same holds for a check in an earlier step ([ADR-0056](0056-checks-before-a-build.md), decisions 8 and 10).
6. **Lockfile for actions.** An action recorded for the workflow in `.github/workflows/actions.lock` counts as pinned: GitHub runs the recorded commit and checks its repository. Calls of reusable workflows are not covered by that file and are still reported. A lockfile that differs in any way from the known format (`v0.0.3`) is ignored and listed as not checked.
7. **`actions/checkout`.** Since 2.8, 3.7, 4.4, 5.1, 6.1 and 7.0 it refuses the code of forks in `pull_request_target` and `workflow_run` unless `allow-unsafe-pr-checkout` is set. A commit does not say which release it is, so that case is `possible`.
8. **Bounded and offline.** The rules read only the files that were scanned, run nothing and use no network. The work per file is limited. A file above the limit ends the scan with exit code 3 and is never shown as clean.
9. **Identity.** A finding is identified by rule, file, job, step name and expression, not by line, so it survives edits elsewhere in the file.

## Consequences

- Nearly every project gets medium or low findings for unpinned actions. They are warnings and leave the exit code alone unless `fail_severity` is lowered.
- On the workflows of 13 public repositories (2026-12-25), the results of `AG-CI-001` (327) and `AG-CI-004` (25) were the same as those of a separate checker written in Python. The only difference was one repository with an `actions.lock`, which that checker does not read. There was one finding of `AG-CI-003`, marked possible, and none of `AG-CI-005`. This measures agreement, not how many weaknesses are missed.
- Not detected: pull request code checked out by other events than the two named (`issue_comment` was added by [ADR-0048](0048-checkout-after-a-comment.md)); runs started by `pull_request` on self-hosted runners; poisoned caches and artifacts; programs that run project code but are not in the list of known commands (reported as possible after a checkout); values that pass through step outputs (listed as not checked); jobs without a secret and with a read-only token for `AG-CI-003`.
- Findings cannot be accepted with an exception yet. A file can be left out with `scope.exclude` ([ADR-0036](0036-scope-exclusions.md)).

## Alternatives considered

- **Run an existing workflow linter.** Rejected: a scan starts no other programs, and the results need the evidence and identity of all other findings.
- **Look up commits and tags at GitHub.** Rejected for now: it would send the names of the used actions to a third party during a scan. The missing check is listed instead.
- **Report every checkout of a pull request as high.** Rejected: maintained workflows guard it with labels, environments or permission checks, and failing on all of them would teach people to ignore the rule.
