<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Release cooldown

English | [Bahasa Indonesia](release-cooldown.id.md)

Malicious versions of popular packages are usually found and removed within hours or days. The release cooldown makes use of that: `antguard scan` reports every package version that was published less than a minimum time ago (3 days by default) and fails the scan.

## Setting

```yaml
# .antguard.yaml
minimum_release_age: 3d
```

| Value | Meaning |
| --- | --- |
| not set, or empty | `3d` |
| a duration such as `7d`, `36h` or `1d12h` | That cooldown, at most `90d` (the release index never reaches further back) |
| `0` | The cooldown is off. The report says so |

A number without a unit (`3`), a negative value or anything else is a configuration error (exit code `2`). `ANTGUARD_MINIMUM_RELEASE_AGE` overrides the file.

## Filling the release index

By default the scan never asks a registry. Publication times come from the release index in the local database, which has to be built first and refreshed daily:

```bash
antguard db update --source release-index --ecosystem PyPI --ecosystem Go
```

The index must reach back at least as far as the cooldown. By default it covers 7 days for Go and 30 days for PyPI and crates.io; for a longer cooldown pass `--window` on every update, for example `--window 14d`. Otherwise the versions are reported as not checked (`window_too_short`); `db update` warns when the window is shorter than the `minimum_release_age` it finds in its own configuration. See [release index](cli.md#release-index) for which ecosystems are available and how long the first run takes.

### npm

npm publishes no list of publication times, so there is no release index for it, and npm packages are not checked by default. You can let the scan ask the npm registry about each package:

```bash
antguard scan --registry-lookup        # or ANTGUARD_REGISTRY_LOOKUP=true
```

**This sends the names of the public npm packages you use to `registry.npmjs.org`.** Names that are private, or that could be, are not sent and stay not checked. For `pnpm-lock.yaml`, `bun.lock` and Yarn 2 and later, which do not record the registry, you first have to declare it. [Registry lookups](network.md#registry-lookups) describes exactly what is sent, to whom, and the limits. The option also asks about the [provenance](#emergency-exemption) of a few versions.

## Outcomes

| Outcome | Meaning | Effect |
| --- | --- | --- |
| Too new | Published less than the minimum age ago | Finding `AG-REL-001`, exit code `1` (`POLICY_FAIL`) |
| Excepted | Too new, but accepted by an [exception](#exceptions) | Listed; does not change the exit code |
| Exempt | Too new, but covered by the [emergency exemption](#emergency-exemption) | Warning with the label `cooldown-emergency-exempt` |
| Older per the index | The index covers the whole cooldown period and does not contain the version in it | None |
| Not checked | The age is unknown | Listed with counts per ecosystem and reason. It did **not** pass the cooldown |
| Not applicable | A git, URL or local path dependency, which is not a registry release | Counted separately |

Reasons for "not checked" (in JSON: `release_cooldown.not_checked[].reason`):

| Reason | Meaning |
| --- | --- |
| `no_index` | The database has no release index for the ecosystem |
| `out_of_scope` | A kind of version the index leaves out: Go pseudo-versions and the Go standard library |
| `window_too_short` | The index does not reach back as far as the cooldown |
| `not_listed` | crates.io only: the version is not in the daily snapshot of the registry, so it was published later or does not exist there |
| `index_outdated` | The version is absent from an index that was last fetched more than 24 hours ago, so it may be newer than the index |
| `unresolved_version` | The scanned files do not determine the version |
| `other_registry` | The lockfile or requirements file names another registry than the public one the index describes (declare a mirror under [`public_mirrors`](cli.md#public-mirrors)), or the version is a local Python version such as `2.1.0+cu118` |
| `internal_package` | Registry lookup: the name is declared under `internal_packages`, so it was not sent |
| `registry_not_recorded` | Registry lookup: the file does not say which registry the package comes from, so its name was not sent |
| `not_in_registry` | Registry lookup: the public registry does not have this package or version |
| `lookup_failed` | Registry lookup: the registry gave no usable answer |
| `lookup_limit` | Registry lookup: the limit of requests or time was reached |

Versions that were not checked do not change the exit code. If you rely on the cooldown in CI, look at `release_cooldown.summary.not_checked` in the JSON report.

A release index that exists but is older than 24 hours follows the [freshness rules](cli.md#freshness): it fails the scan in CI and in air-gapped mode (`DB_STALE`, exit code `3`) and is a warning otherwise. Only the indexes of ecosystems the project uses are judged. Relaxing `db.max_age` stops that failure, but absent versions are still reported as `index_outdated`.

## Emergency exemption

A cooldown must not hold back the release that repairs a vulnerability under attack. A version that is too new becomes a warning when **all** of these hold:

1. It fixes a vulnerability of the same package that is in the CISA KEV catalog or has a critical CVSS rating. This is decided from the published ranges: earlier versions are affected and this version is not, in every record of the vulnerability.
2. The fixed version named by the advisory is itself still inside the cooldown. If the fix has been available for longer, use that release instead of the newest one.
3. The advisory data is complete and current, no advisory reports the version as malicious, and none is undetermined for it.
4. The provenance of the version is verified.

> **Limitation: the exemption is never granted today.** AntTechGuardian does not verify the signatures of attestations yet, so condition 4 is never met and an emergency patch still fails the scan. The report names the vulnerability that is fixed and every condition that is not met, so you can decide. To accept the patch, check the release yourself and add an [exception](#exceptions) for that version.

With `--registry-lookup` the scan also asks npm or PyPI about the provenance of such a version and shows what they say, to help you check the release. [Registry lookups](network.md#registry-lookups) describes what is sent. In JSON it is `emergency_exemption.provenance` of the finding:

| Value | Meaning |
| --- | --- |
| `claimed` | The registry shows attestations that name the hashes in your lockfile and a source repository. `provenance_claim` has the repository, workflow and commit. **The signature is not verified, so this proves nothing:** compare the repository with the one you know for this package |
| `unverified` | A file has no attestation, or an attestation names another file, another hash or contradicting repositories. Most packages have none, so this alone is not a sign of an attack |
| `unknown` | Nothing was asked or answered; `provenance_reason` says why. `requirements.txt`, `Pipfile.lock` and Yarn 2 and later do not record the hashes that are needed |
| `verified` | Reserved for verified signatures. Not reported yet |

## Exceptions

An exception in `.antguard.yaml` accepts one version until it expires, at most 90 days ahead:

```yaml
policy:
  exceptions:
    - rule: release-cooldown
      package: pkg:pypi/example@1.2.3
      reason: Fixes an outage, release reviewed by hand
      expires: 2027-01-15
```

The version stays in the report, marked as accepted (`cooldown.excepted[]` in JSON). See [policy](policy.md) for the details.

## Limits

- A private package that the lockfile does not mark as such (for example a private Go module, or a `requirements.txt` used with a private index) is absent from the public index and counted as "older per the index".
- A version published after the last index update is not known to the index. The 24 hour limit bounds that gap.
- For Go, the publication time is when the public module mirror first served the version. An old tag that nobody requested before looks new.
- Git dependencies are not covered: a commit from this morning is not reported by this rule.

## The same protection in your package manager

A scan sees a version after it was written to the lockfile. Package managers can refuse it while resolving. The following settings were checked against the official documentation on 2026-12-24:

| Tool | Setting for 3 days | Notes |
| --- | --- | --- |
| [pnpm](https://pnpm.io/settings/dependency-resolution) | `minimumReleaseAge: 4320` in `pnpm-workspace.yaml` | In minutes; the documented default is `1440` (one day). `minimumReleaseAgeExclude` lists exceptions |
| [npm](https://docs.npmjs.com/cli/v11/using-npm/config) | `min-release-age=3` in `.npmrc` | In days; not set by default |
| [uv](https://docs.astral.sh/uv/reference/settings/) | `exclude-newer = "3 days"` under `[tool.uv]` in `pyproject.toml` | Also accepts a date or an ISO 8601 duration. `exclude-newer-package` sets exceptions |
| [Renovate](https://docs.renovatebot.com/key-concepts/minimum-release-age/) | `"minimumReleaseAge": "3 days"` in `renovate.json` | Security updates bypass it |
