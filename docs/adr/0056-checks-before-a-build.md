<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0056: Checks before a privileged build of a pull request

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Rule `AG-CI-003` ([ADR-0035](0035-ci-hardening-rules.md)) reports workflows that check out and build a pull request with access to secrets. For `pull_request_target` and `workflow_run` it lowered the finding when a check stood before the checkout, but ignored a check between the checkout and the build. A workflow that asks for a label or for the permission of the author before it builds was therefore reported as certain. For `issue_comment`, [ADR-0048](0048-checkout-after-a-comment.md) already looked at both places and had a stricter definition of a check.

The rule also listed a reusable workflow that checks out a pull request as not checked, but only if it used `actions/checkout`.

## Decision

1. **One definition for all three events.** What counts as a check is decided as in decision 3 of ADR-0048: a condition that some outsider passes is not a check. For a pull request this also covers its `author_association`, the login and type of its author, conditions on another action than `labeled`, and conditions that only ask for the absence of a label. An outsider cannot set labels.
2. **A check before the first certain build lowers the finding to medium** with the reason `guarded`. It never removes the finding: the file does not show whether the check is sufficient.
3. **Order matters.** A check after a step that certainly runs the code changes nothing, and neither does one in the same step or in a file of the pull request. If one build is behind a check and another is not, the finding stays high.
4. **A failed step only stops steps that wait for it.** A step with `always()`, `failure()`, `cancelled()` or `!cancelled()` runs in spite of an earlier check.
5. **The condition of a step only skips that step.** It makes the step a check only if the script can end the job (`exit`, `setFailed`).
6. **Results of steps that do not know the author are not a check:** those of the actions of GitHub under `actions/`, except `actions/github-script`, and of two common actions that list changed files. Any other result may come from a check and counts as one.
7. **`access_from_caller` covers commands too:** `gh pr checkout`, and `git checkout`, `switch`, `reset`, `merge` or `pull` in a step that names a pull request. `git merge-base` and similar commands are not a checkout.

The rule about script injection (`AG-CI-005`) keeps its own, wider definition.

## Consequences

- Findings go from high to medium for a check between checkout and build. They go from medium to high where the old definition took something for a check that outsiders pass, such as `github.actor != 'dependabot[bot]'`. The default policy fails on high.
- Finding IDs do not change.
- The workflows of 71 public repositories (2026-12-25) gave the same results before and after. They show no side effect, but no case of the changed patterns either; the evidence for those are the fixtures.
- Whether a step is a check is still decided by words such as `permission` in its values. An unrelated step with such a word lowers a finding. In a step that changes the mode or owner of files, such as `chmod`, the word `permission` does not count.
- A job that needs a job with a check counts as behind it, also with `always()`.
- Not detected: a `git fetch` in one step with the `git checkout` in another, and checkouts in scripts.

## Alternatives considered

- **Count every condition as a check.** Rejected: `if: steps.cache.outputs.cache-hit != 'true'` in front of `npm ci` is common, and would turn a certain finding into a warning.
- **Remove the finding when the check looks complete.** Rejected for the reason given in ADR-0048: the file would have to show that the check cannot be passed.
