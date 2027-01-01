<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0056: Checks before a privileged build of a pull request

- **Status:** Accepted
- **Date:** 2026-12-25
- **Amended:** 2026-12-26 (decisions 8 and 9), 2027-01-01 (decision 8 also applies to `AG-CI-005`), 2027-01-02 (decision 10)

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
8. **A job waits for a check only as far as its condition says.** GitHub skips a job when one it needs, directly or through others, failed or was skipped, unless its condition calls `success()`, `always()`, `failure()` or `cancelled()`. Such a condition is evaluated for the case that every check among the needed jobs kept the outsider out: a job whose steps check ends with `failure`, one whose own condition checks is `skipped`. If the condition can still hold, the job is not behind the check. `always() && needs.check.result == 'success'` is behind it. `always() && !contains(needs.*.result, 'failure')` is behind a check that fails, but not behind one that is skipped. A result that is not known, such as an output or the result of a job without a visible check, may come from a check and counts as one.
9. **A fetch is followed to later steps of the job.** The rule keeps the names under which `git` stores a fetched pull request: `FETCH_HEAD`, which the next fetch replaces and which stands for the first refspec; the local branch or remote ref that a refspec names, also with `*`; branches and tags made from these; the commit; and every branch of a remote that is the repository of the pull request. A later `git checkout`, `switch`, `reset`, `merge` or `pull` of such a name is a checkout. Variables are replaced by the `env` of the step, the job and the workflow, so `pr-$NUMBER` and `pr-${{ github.event.number }}` can be the same name. A name is only forgotten when a command that certainly runs replaces it. As for other `git` commands, the finding has level medium. The same applies to `access_from_caller`.
10. **`AG-CI-005` evaluates the condition of a step like that of a job.** After a check in the same job, the condition of a later step is evaluated as in decision 8, for the case that this check failed: `success()` is false, `always()` and `failure()` are true, `job.status` is `failure`, and so are `outcome` and `conclusion` of the check. With several checks, each is looked at on its own. `always()`, `!cancelled()` and `success() || failure()` are not behind the check; `!failure()` and `always() && steps.check.outcome == 'success'` are. A check with `continue-on-error: true` stops neither its job nor the jobs that need it, so it does not count. If `continue-on-error` is an expression whose value the file does not show, the check counts and the finding stays possible.

The rule about script injection (`AG-CI-005`) keeps its own, wider definition of a check: any condition on who caused the event counts. Whether a job waits for such a check in a job it needs is decided as in decision 8, and whether a step waits for one in its own job as in decision 10.

## Consequences

- Findings go from high to medium for a check between checkout and build. They go from medium to high where the old definition took something for a check that outsiders pass, such as `github.actor != 'dependabot[bot]'`. The default policy fails on high.
- Finding IDs do not change.
- The workflows of 71 public repositories (2026-12-25) gave the same results before and after. They show no side effect, but no case of the changed patterns either; the evidence for those are the fixtures.
- Whether a step is a check is still decided by words such as `permission` in its values. An unrelated step with such a word lowers a finding. In a step that changes the mode or owner of files, such as `chmod`, the word `permission` does not count.
- Since the amendment, findings go from medium to high for a job with `always()` or a similar function that runs although the check failed. New medium findings appear for a fetch and a checkout in two steps.
- Since 2027-01-01 the same holds for `AG-CI-005`: a script injection in a job that runs although the check failed goes from medium to high. A condition that is not understood still counts as waiting for the check.
- Since 2027-01-02 the same holds for a step that runs although a check in its own job failed. The results of `AG-CI-003` did not change. On 2,975 workflow files of 120 public repositories no result changed. Among 768 public workflow files chosen by a code search for these conditions, one finding went from medium to high: a step with `always()` after a step that refuses users without write access.
- `AG-CI-003` still decides by the words in the condition of a step (decision 4), so it takes `!failure()` for a condition that ignores a failed check.
- For `AG-CI-005`, a step that asks for the result of a check with `continue-on-error` is always possible and never certain, also when it asks for the failure or for `conclusion`, which is then `success` for everybody. `continue-on-error` of a whole job is not looked at.
- Not detected: checkouts in scripts; names that a script computes (`SHA=$(git rev-parse FETCH_HEAD)`) or hands over through `GITHUB_ENV`; `git worktree add`, `rebase`, `cherry-pick`, `restore` and `archive`; repositories outside the workspace or in a directory that a variable names. That a later step returns to the code of the repository with `git checkout main` is not followed, and neither is `continue-on-error` for `AG-CI-003`.

## Alternatives considered

- **Count every condition as a check.** Rejected: `if: steps.cache.outputs.cache-hit != 'true'` in front of `npm ci` is common, and would turn a certain finding into a warning.
- **Remove the finding when the check looks complete.** Rejected for the reason given in ADR-0048: the file would have to show that the check cannot be passed.
