# Policy

English | [Bahasa Indonesia](policy.id.md)

After a scan has matched packages and checked lockfiles, the policy decides which findings fail it. The rules are built in; a small `policy` section in `.antguard.yaml` adjusts them.

## Built-in rules

| Rule | Applies to | Effect |
| --- | --- | --- |
| `block-malware` | A package version that an advisory reports as malicious, or a package file whose hash an advisory records as malicious under another name | Fails |
| `kev-block` | A vulnerability in the CISA Known Exploited Vulnerabilities catalog | Fails |
| `kev-ransomware` | A KEV entry with known ransomware use | Fails |
| `release-cooldown` | A version published less than `minimum_release_age` ago (`AG-REL-001`, see [release cooldown](release-cooldown.md)) | Fails; a warning under the emergency exemption; accepted under an exception |
| `severity-threshold` | Every other finding with a risk level, including [lockfile integrity](cli.md#lockfile-integrity), [dependency confusion](cli.md#dependency-confusion) and [CI hardening](cli.md#ci-hardening) | Fails from `policy.fail_severity` on (default `high`), a warning below it; dependency confusion findings can be accepted under an exception |
| `severity-unknown` | A finding without a risk level, for example an advisory without a CVSS vector that GitHub does not rate either | Fails: missing data is not low risk |

Several rules can apply to one finding; the strongest effect counts. `block-malware`, `kev-block`, `kev-ransomware` and `severity-unknown` cannot be turned off or given exceptions. The risk level is explained in the [risk model](risk-model.md).

## Settings

```yaml
# .antguard.yaml
policy:
  fail_severity: high                    # critical, high, medium or low
  exceptions:
    - rule: release-cooldown
      package: pkg:pypi/example@1.2.3    # one exact version
      reason: Fixes an outage, release reviewed by hand
      expires: 2027-01-15                # or an RFC 3339 time
    - rule: AG-DEPCONF-001
      package: pkg:npm/%40acme/tool@2.0.0
      reason: Our own package, published by mistake, checked by hand
      expires: 2027-01-31
```

- `fail_severity: medium` or `low` makes the scan stricter. `critical` turns findings of high risk into warnings, except for the rules above that always fail.
- Only `release-cooldown`, `AG-DEPCONF-001` and `AG-DEPCONF-002` accept exceptions, and each entry is for one of them. An exception names one version as a Package URL without qualifiers, so the next release is checked again. It covers the version in every file, and nothing but the findings of its rule: if an advisory later reports the version as malicious or vulnerable, that finding is judged as usual.
- The package must be a valid name with a valid version, not a scope, prefix or range. `release-cooldown` accepts npm, PyPI, crates.io and Go packages, the [dependency confusion](cli.md#dependency-confusion) rules npm, PyPI and crates.io packages. An entry that can never apply makes the policy invalid. PyPI spellings are equivalent: `Acme_Utils@1.0-RC1` is `acme-utils@1.0rc1`. Go versions are written as in `go.mod`, with the `v`.
- For the dependency confusion rules, an unpinned requirement cannot have an exception; pin it first. Entries that are listed as "Registry not known" are not findings, and no exception hides them. The verdict of an accepted finding names `severity-threshold`, the rule that would have judged it.
- An exception that expired accepts nothing, and one that matches no finding is listed as not needed. Check its spelling and version if you expected it to apply: npm names are case sensitive, crate names keep `_` and `-` apart, and `1.0` is not `1.0.0`.
- `reason` and `expires` are required. A date means 00:00 UTC of that day, and on the day itself the exception no longer applies. An expiry more than 90 days after the scan is invalid.
- The section is read from the configuration file only, not from environment variables.

An unknown key, a value that is not understood or a `policies` section makes the policy invalid: the scan stops before it starts, with exit code `3` (`POLICY_INVALID`). A setting that has no effect is never ignored silently.

> **Anyone who can change `.antguard.yaml` can relax the policy,** also in the pull request that is being scanned. The report shows the threshold in use (`policy.fail_severity` in JSON) and every exception. Have changes to the file reviewed, for example with CODEOWNERS. Reading the policy from the base branch is planned.

## Result

Accepted and warned findings stay in the report with their evidence. Every finding names its verdict, and the text report ends with one of these lines:

| Status in JSON | Meaning | Exit code |
| --- | --- | --- |
| `fail` | At least one rule failed | `1`, or `3` if the scan is also incomplete |
| `incomplete` | No rule failed, but the scan is incomplete. This is not a pass | `3` |
| `warn` | No rule failed; at least one finding is a warning | `0` |
| `pass` | No rule failed or warned | `0` |

`exit.reasons[]` has one `POLICY_FAIL` entry per failing rule, with the rule in `message`. The findings behind it have `policy.action` `fail` and the rule in `policy.rules`.

Packages that could not be checked, such as npm packages without a release index, are not findings. They are listed as not checked and do not change the exit code.

Conditions written as expressions, presets and organisation policies are not available yet. The design is recorded in [ADR-0026](adr/0026-built-in-policy.md) and [ADR-0032](adr/0032-dependency-confusion-exceptions.md).
