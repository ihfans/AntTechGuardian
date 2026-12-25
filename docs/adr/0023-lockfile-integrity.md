# ADR-0023: Lockfile integrity rules

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

A lockfile decides what is installed, but it is long, generated and rarely reviewed line by line. In a lockfile injection a pull request keeps the name and version of a package and changes where it is downloaded from, or removes the hash that would reveal the change. Advisory matching cannot see this, because the name and version stay harmless.

What a lockfile records differs per format:

| Format | Source per package | Hash |
| --- | --- | --- |
| npm (`package-lock.json`, `npm-shrinkwrap.json`) | `resolved`: tarball URL, or git URL with a commit | `integrity` (SRI) for tarballs; none for git |
| Yarn 1 | `resolved` URL | `integrity`; older files only have the SHA-1 after `#` in the URL |
| Yarn 2 and later | locator; the URL only when it differs from the registry (`__archiveUrl`) or is not a registry package | `checksum`; left out for packages with `conditions` that were not downloaded |
| pnpm | none for registry packages; `tarball` or a repository for others | `integrity` for registry packages; for plain tarballs only since 10.26.0 ([CVE-2025-69263](https://nvd.nist.gov/vuln/detail/CVE-2025-69263)) |
| Bun | URL only when it is not the default registry | `integrity` for registry packages; for git and tarballs only in recent releases |
| poetry, PDM | index only when it is not the default; file names | hash per file |
| uv | index, and a URL per file | hash per file |
| Pipfile.lock | sources for the whole file | list of hashes |
| `requirements.txt` | index options for the whole file | optional; once one hash is present pip requires one for every requirement |
| Cargo.lock | registry or git URL | `checksum` for registry packages; `<none>` in version 1 files means missing |

A missing hash matters in practice: pnpm versions before 10.34.0 and 11.4.0 skip verification when `integrity` is absent ([CVE-2026-50021](https://osv.dev/vulnerability/CVE-2026-50021)).

## Decision

1. **Rules.** `internal/engine/lockintegrity` produces findings of kind `rule` with stable identifiers and the fixed levels `lockfile-integrity/v1`:

   | Rule | Meaning | Level |
   | --- | --- | --- |
   | `AG-LOCK-001` | the file is downloaded from a host that is not a configured registry, or its source cannot be read with certainty | high |
   | `AG-LOCK-002` | the package is installed from a version control repository | medium with a commit, high for a branch, a tag or nothing |
   | `AG-LOCK-003` | the transport is not encrypted, or TLS verification is turned off (`--trusted-host`, `verify_ssl: false`) | high |
   | `AG-LOCK-004` | there is no usable hash although the format records one for this kind of source; one finding for a file without most of them ([ADR-0054](0054-package-manager-registries-and-missing-hashes.md)) | medium |
   | `AG-LOCK-005` | the file names a registry that is not configured | medium; high when the project configured its registries |
   | `AG-LOCK-006` | the URL or file name belongs to another package or version, or the package has a name for which a declaration asks for another one ([ADR-0053](0053-packages-under-another-name.md)) | critical |

2. **Origins.** `domain.Package` keeps one `Origin` per record. Merging the same package from two files, or from two places of one file, keeps every record, so that a clean record never hides a tampered one. Adapters pass the raw URL on, because removing the unusual parts can change which host it names. Raw URLs are never printed: reports show scheme, host, port and path only.
3. **Strict URLs.** `internal/registryurl` accepts only URLs that every parser reads the same way. Backslashes, white space, several `@`, dot segments, a trailing dot, hosts outside ASCII and `xn--` labels are rejected and reported. Hosts are compared without regard to case, a non-default port is another host, and a path prefix ends at a `/`.
4. **Configured registries.** Without configuration the public registries are allowed: `registry.npmjs.org` and `registry.yarnpkg.com`; `pypi.org` and `files.pythonhosted.org`; the crates.io index. `registries.npm`, `registries.pypi` and `registries.cargo` in `.antguard.yaml` each hold a list of https URLs without credentials that **replaces** the default: a project that uses a private mirror only wants to hear about a package that comes from the public registry, which is the pattern of dependency confusion. npm documents `registry.npmjs.org` in `resolved` as a placeholder for the configured registry, so npm projects with a private registry usually list both.
5. **`.npmrc` adds no trust.** It lies in the repository, so the pull request that changes the lockfile can change it too. It must therefore never make a registry trusted. A report that a registry is not configured names the host, so allowing it is one reviewed line in `.antguard.yaml`. That file can be changed in a pull request as well, but there the entry is explicit; reading the configuration from the base branch is planned. Since [ADR-0054](0054-package-manager-registries-and-missing-hashes.md) the file is read to report the registries it names.
6. **Package identity.** On an allowed npm registry the URL must be `<name>/-/<name>-<version>.tgz` for the recorded name (aliases are compared by their real name). For other configured registries a URL without `/-/` is reported as not checkable. Python file names are compared with the normalized name and version.
7. **Not checkable is not passed.** What a format does not record is counted per file, check and reason under `lockfile_integrity.not_checked` and shown in the text report. It does not change the exit code: nearly every pnpm, Yarn 2, Bun and poetry project would fail otherwise.
8. **Exit code.** As with vulnerabilities, every finding failed the run (`POLICY_FAIL`, exit code 1) when this was decided. The [policy](../policy.md) now decides.
9. **Finding identity.** Rule, file, package and the reported source identify a finding. Accepting one git repository for a package does not accept another one.

## Consequences

- Positive: tampered sources are found offline, for eleven lockfile layouts, with the line and the reason.
- On the real lockfiles of the test corpus the rules give no finding except for two Bun projects: one has three real git dependencies, the other was generated against a registry on `http://localhost:4873` and has four git dependencies. Both reports are correct, but git dependencies are often intended, so whether they fail a project is left to the [policy](../policy.md).
- Negative: projects with a private registry must configure it. Lockfiles from npm versions with the known defect of leaving out `resolved` and `integrity` are reported, although nobody attacked them; regenerating the lockfile fixes it.
- Not detected: an alias that only published packages could declare, which is listed as not checkable (see [ADR-0053](0053-packages-under-another-name.md)); a redirect made by the registry configuration of the machine; a wrong hash, since nothing is downloaded. The archive URL of a GitLab repository is treated as a plain URL.
- Not covered: `go.sum` (the Go toolchain verifies it against the checksum database), manifests and container image references. They are listed as not checkable.

## Alternatives considered

- **Trust the registries of `.npmrc` or `.yarnrc.yml`.** Rejected, see 5.
- **Add configured registries to the defaults.** Rejected: a package that silently moves to the public registry would pass.
- **Treat a source that is not recorded as passed, or as a failure.** Rejected: the first hides a gap, the second makes the check useless for whole package managers.
- **Compare hosts with `net/url` alone.** Rejected: it accepts text that package managers read as another host.
- **Download packages to verify hashes.** Rejected: a scan does not use the network.
