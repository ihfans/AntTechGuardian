<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0041: Regression corpus with labels from advisory sources

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

The fixtures in `testdata/fixtures` test parsers: each has the package list of one format. Golden files record what a scan prints. Neither can say whether a verdict is right, because a golden file is made from the output it later checks. A wrong version comparison would be recorded as the expected result.

To find regressions in verdicts, and to count false positives and false negatives, the expected result must come from somewhere else.

## Decision

1. **A separate corpus** in `testdata/regression` with small projects, real versions and real advisory records. Vulnerable and fixed versions are pairs. Every ecosystem and every rule has a case that must report and one that must not; a test fails when a rule is added without them.
2. **Labels come from the publishers.** Whether a version is affected is the answer of OSV.dev, compared with the range that the GitHub Advisory Database states. Rules, verdicts and exit codes are derived from the documentation. The output of `antguard` is never a source.
3. **Closed world.** Every record of the corpus about a package of a case has a label there, also if it does not affect the version. A finding without a label is an error, so false positives cannot go unnoticed.
4. **Differences are recorded, not adjusted.** A known difference is listed with its exact content and the reason. The test fails on any other difference, and also when a listed one disappears.
5. **The real path.** The test imports the records with `db update` from a local server and runs the scan command with a fixed clock. Import, storage, matching, rules, policy and exit code are all part of the check. No network is used.
6. **An independent check.** `check_labels.py` compares the labels with the sources without any code of `antguard`. It is run by hand, because its online part depends on data that changes.
7. **Machine-readable.** `internal/testutil/regression` loads the corpus and compares a report with a case. The result has counts of true and false positives and negatives, so a measurement can use the same labels.
8. **Malware as metadata only.** Names, versions and advisories, with placeholder hashes. No code of a malicious package is stored.

## Consequences

- Records are copies from one day. An advisory that is corrected later does not change the test until someone refreshes the copy and reviews the labels.
- The corpus is small and chosen by hand. Its counts show whether something broke; they do not estimate how often `antguard` is wrong on other projects.
- Verdicts derived from the documentation are only as good as its reading. A mistake in a document would be a mistake in the label.
- When it was introduced, 28 deliberate faults were put into version ranges, matching, rules and policy one at a time. The corpus found all of them.
- Three differences were known at that point:
  - PyPI records with a git range next to the version range end as incomplete also for fixed versions, as [ADR-0013](0013-vulnerability-matching.md) decided. They no longer do since [ADR-0059](0059-git-ranges-next-to-release-ranges.md).
  - `issue_comment` workflows that check out pull request code are not reported, a limit named in [ADR-0035](0035-ci-hardening-rules.md) at that time. They are since [ADR-0048](0048-checkout-after-a-comment.md).
  - An advisory that GitHub rates without publishing a CVSS vector has the level `unknown`, because only vectors are read.

## Alternatives considered

- **Extend `testdata/fixtures`.** Every parser test reads all of it, and its expectations describe one format, not a verdict.
- **Golden reports of whole scans.** Easy to make and update, but they approve whatever the scan prints.
- **Labels from another scanner.** It would measure agreement with that scanner, including its mistakes.
- **Query the advisories during the test.** The result would change from day to day and need a network.
