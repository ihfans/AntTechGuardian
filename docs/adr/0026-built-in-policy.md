# ADR-0026: Built-in policy

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Until now every finding failed the scan, whether it was a malicious package or a git dependency someone chose on purpose ([ADR-0013](0013-vulnerability-matching.md), [ADR-0022](0022-release-cooldown.md), [ADR-0023](0023-lockfile-integrity.md)). Three checks each added their own `POLICY_FAIL` reasons. A gate that fails on everything gets switched off. A full policy language (CEL expressions, presets, organisation policies) is planned for later; this decision covers the fixed rules that come first.

## Decision

1. **One evaluation.** `internal/policy` judges the findings of every check as one list of `domain.Finding`. Checks no longer decide about exit code 1. They still report on their own why a scan is incomplete (exit code 3).
2. **Rules.** `block-malware`, `kev-block`, `kev-ransomware`, `release-cooldown`, `severity-threshold` and `severity-unknown`, as described in [policy](../policy.md). Malware, KEV entries and findings of high or critical risk fail; medium and lower are warnings.
3. **No finding without a decision.** Rule findings that do not have their own policy rule are judged by their risk level. A finding without a risk level fails, because missing data must not read as low risk. A new check that forgets to set a level therefore fails closed.
4. **The threshold is configurable, the floor is not.** `policy.fail_severity` accepts `critical` to `low`. Malware and KEV entries fail at every threshold.
5. **Exceptions only for the cooldown** (extended to dependency confusion by [ADR-0032](0032-dependency-confusion-exceptions.md)). An emergency patch stays blocked until there is a source of provenance data, so a reviewed way out is needed. Before, the only one was to lower `minimum_release_age` for every package. An exception names one exact version, a reason and an expiry of at most 90 days. Without the version it would also accept the next release, which is the case the cooldown exists for. The package is checked as strictly as in ADR-0032: a name, version or ecosystem to which the cooldown can never apply is an error, and equivalent PyPI spellings are the same package. Next to npm, PyPI and crates.io, the cooldown accepts Go modules with a version as `go.mod` writes it.
6. **Not checked is not a finding.** Packages of ecosystems without a release index are shown as not checked and do not change the exit code. Failing them would fail every npm project.
7. **Strict section.** Unknown keys in `policy` and a `policies` section are errors. Elsewhere in the file unknown keys are ignored, but a policy rule that is dropped silently is a gate that does not exist. An invalid policy is `POLICY_INVALID` (exit code 3) and is raised by `scan` only, so `db update` and `explain` keep working.
8. **Reasons name rules.** `exit.reasons[]` has one entry per failing rule instead of one per finding. Each finding carries its verdict.

## Consequences

- A scan can exit with 0 and still list findings. The report therefore ends with a separate policy line, and `warn` is a status of its own.
- The JSON field `action` of cooldown findings is replaced by the `policy` object that all findings have.
- `.antguard.yaml` is part of the scanned repository, so a pull request can relax the policy that judges it. The report shows the threshold and all exceptions; reading the policy from the base branch is separate work.
- Advisories without a CVSS vector fail as `severity-unknown` (since [ADR-0044](0044-publisher-severity-rating.md) only if GitHub does not rate them either). In the lockfiles of the test corpus most of them come from RustSec.
