<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0048: Pull request code checked out after a comment

- **Status:** Accepted
- **Date:** 2026-12-25
- **Extended by:** [ADR-0056](0056-checks-before-a-build.md), which applies decision 3 to the other two events

## Context

Many projects start a build with a comment such as `/test`. The event `issue_comment` runs the workflow of the default branch with the secrets and the token of the repository, also when somebody without any role comments. If the workflow then checks out and builds the pull request, everybody can run code with those privileges. Rule `AG-CI-003` ([ADR-0035](0035-ci-hardening-rules.md)) only looked at `pull_request_target` and `workflow_run`.

Two facts differ from those events:

- `actions/checkout` does not refuse forks here. In the releases 2.8.0, 3.7.0, 4.4.0, 5.1.0, 6.1.0 and 7.0.1 the check returns at once unless the event is `pull_request_target` or `workflow_run` (`src/unsafe-pr-checkout-helper.ts` and the built `dist/index.js`, read on 2026-12-25).
- The event contains the number of the pull request but not its commit. Workflows use `refs/pull/N/head`, `gh pr checkout`, or an earlier step that asks the API.

The usual protection is a check of `github.event.comment.author_association`. It says who commented. It does not say which code runs: the job starts later than the comment, and in between the author of the pull request can push something else.

## Decision

1. **`AG-CI-003` covers `issue_comment`** with the same levels and the same requirement of a secret or a writable token. The release of `actions/checkout` does not matter for this event.
2. **A check lowers the finding to medium, it does not remove it.** The reason is `code_can_change_after_comment`. This holds for the association, a named account, an environment, a label and an earlier permission check. Some workflows compare the time of the last commit with the time of the comment. The rule does not recognize such a step, so the message asks to check for one.
3. **A condition counts as a check only if it keeps outsiders out.** It is evaluated with each association that people without a role can have: `NONE`, `FIRST_TIMER`, `FIRST_TIME_CONTRIBUTOR` and `CONTRIBUTOR`. A condition that one of them passes changes nothing; one merged pull request makes somebody a contributor. The same goes for conditions that only exclude bots or one account, compare the commenter with the author of the pull request, or look at the text of the comment.
4. **Conditions that exclude pull requests exclude the finding**, such as `!github.event.issue.pull_request`. The rule about script injection keeps treating the event as a comment on any issue.
5. **A commit from an earlier step is possible at most.** If the ref is an output of a step or job that names the head commit of a pull request, the finding is medium with the reason `ref_from_earlier_step`. This goes by names, such as `headRefOid` or `head.sha`. Any other output is listed as `checkout_ref_not_known`.
6. **A step that may be skipped replaces nothing.** A directory keeps the code of an earlier checkout until another one certainly runs, whichever outsider comments. This now also holds when the later checkout gets a pull request itself, or puts trusted code into a subdirectory, and for the other two events.

## Consequences

- Maintained workflows with an association check get a medium finding, which is a warning by default. Without a check the scan fails.
- On the workflows of 19 public repositories (2026-12-25), 11 of which use `issue_comment`, this added 6 findings, all medium: 5 with a check of the commenter and 1 whose job does not clearly run the code. All other results stayed the same. The workflows were read by hand for the findings, not to count what is missed.
- `COLLABORATOR` and `MEMBER` do not prove write access. The finding stays medium in any case, so the difference has no effect.
- Not detected: `issue_comment` workflows that pass only the number of the pull request to a reusable workflow, a local action or a script that does the checkout; a `git fetch` in one step with the `git checkout` in another (found since the amendment of [ADR-0056](0056-checks-before-a-build.md)); actions that check out the code themselves; other events such as `repository_dispatch` started by a comment.

## Alternatives considered

- **Treat an association check as safe.** Rejected: the code can change after the comment, and the file would have to show that it cannot.
- **Keep high in spite of a check.** Rejected: an attack then needs a trusted person to comment at the right time, and failing on all of these workflows would teach people to ignore the rule.
- **Follow the outputs of steps.** Rejected: it would mean interpreting shell scripts and the code of actions.
