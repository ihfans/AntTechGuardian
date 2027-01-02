# antguard command-line reference

English | [Bahasa Indonesia](cli.id.md)

> AntTechGuardian is pre-alpha. This page documents the behaviour that is
> already implemented: global flags, configuration, exit codes, language,
> colors, shell completion, project discovery with `antguard scan` and the
> local vulnerability database (`antguard db`). Only the ecosystems listed
> under [supported formats](#supported-formats) are parsed.
>
> New here? Read [getting started](getting-started.md),
> [use in CI](ci.md), [exit codes](exit-codes.md) and
> [configuration](configuration.md) first. This page is the reference.

## Commands

| Command | Purpose |
| --- | --- |
| `antguard scan [path]` | Find the manifests and lockfiles of a project and report coverage, fail-closed. See [antguard scan](#antguard-scan). |
| `antguard explain <id> [path]` | Explain how an advisory, finding or rule concerns a project. See [antguard explain](#antguard-explain). |
| `antguard why <package> [path]` | Show why a package is in a project. See [antguard why](#antguard-why). |
| `antguard version` | Print version, commit, build date, Go version and platform. The text form always ends with the attribution line `by:sumberdev · https://sumberdev.com`, also with `--quiet`. `--output json` prints a stable JSON object that includes an `attribution` object (`organization`, `url`, `text`) ([schema](../api/version.v1.schema.json)). `antguard --version` is equivalent to the text form. See [attribution](attribution.md). |
| `antguard db update --source osv-direct --ecosystem <name>...` | Download OSV advisories into the local vulnerability database. See [vulnerability database](#vulnerability-database). |
| `antguard db update --source ghsa` | Download the advisories GitHub reviewed, for every ecosystem. `--source ghsa-malware` reads GitHub's recent malicious package advisories. See [GitHub Advisory Database](#github-advisory-database). |
| `antguard db update --source cisa-kev` | Download the CISA Known Exploited Vulnerabilities catalog into the local database and print how many KEV CVEs map to advisories. See [CISA KEV](#cisa-kev). |
| `antguard db update --source release-index` | Build the index of recently published Go, PyPI and crates.io versions that the release cooldown reads offline. See [Release index](#release-index). |
| `antguard db status` | Show the location, size, advisory count, source freshness, the stored KEV catalog with its mapping coverage and the data licenses of the local database, and apply the [freshness rules](#freshness). Offline. |
| `antguard completion bash\|zsh\|fish\|powershell` | Print a shell completion script. `--no-descriptions` omits descriptions. |
| `antguard help [command]` | Show help for any command (same as `--help`). |

Running `antguard` without a command prints the usage to stderr and exits
with code `2`.

## antguard scan

```bash
antguard scan [path] [--output text|json] [--allow-partial] [--db-path <file>]
```

Walks a project directory (default: the current directory), finds its
manifests and lockfiles and hands them to the ecosystem adapters.

`scan` parses the [supported formats](#supported-formats), reports every
other manifest or lockfile it recognizes as `unsupported` (exit code `3`),
and matches the packages against the local vulnerability database (see
[vulnerability matching](#vulnerability-matching)).

### Vulnerability matching

Every package whose version is known (from a lockfile or an exact pin) is
compared with the advisories of the local database, filled with
`antguard db update --source osv-direct --ecosystem <name>`. `--db-path`
selects another database file. The scan never uses the network.

- **Selection.** An advisory applies when one of its affected entries
  names the package's ecosystem and name. Python names are compared in
  their normalized form (`Django` and `django` are the same package), and
  repositories of [GitHub Actions](#github-actions) without letter case;
  other ecosystems compare names exactly. Withdrawn advisories are
  ignored.
- **Versions.** The installed version is evaluated against the published
  ranges and version lists with the ecosystem's own version rules. When a
  range has no end and GitHub states one next to it (`< 3.0.0`), that bound
  is used, except for malicious packages; `antguard explain` shows where
  ([ADR-0039](adr/0039-upper-bound-outside-the-range.md)).
- **Aliases.** Records that describe the same vulnerability (for example
  `PYSEC-...`, `GHSA-...` and `CVE-...`) are merged into one finding per
  package and file, named after the canonical record, with the other
  identifiers as aliases. Each finding has a stable `id` that does not
  depend on line numbers.
- **Evidence.** Each finding lists why it exists: the matching package
  identity, the affected range that contains the installed version, the
  advisory source and when it was fetched, where the version comes from,
  and the dependency path. Confidence is given per dimension; reachability
  and remediation are `not_available` for now.
- **Fail-closed.** The scan exits with `3` when the database is missing
  (`DB_MISSING`), when it has no data for an ecosystem the project uses
  (`DB_MISSING` naming the ecosystem), when a source the scan relies on is
  stale in CI or air-gapped mode (`DB_STALE`; interactive runs only warn,
  see [freshness](#freshness)), and when an advisory cannot be evaluated
  for the installed version and no other record of the same vulnerability
  finds it affected (`MATCH_INCOMPLETE`), for example a range given only as
  git commits. Only the sources of the ecosystems the project uses are
  judged.
- **Git ranges.** When an advisory states the affected releases and also a
  range of git commits, the releases decide. The commits are not evaluated,
  and the report says so: one line with the number of such advisories, the
  list with `--verbose` and in `git_ranges_set_aside` of the JSON report. If
  the range of releases cannot be read, the advisory stays undecided.
- **Local builds of Python packages.** An advisory that names a release as the
  last affected, or lists it, also covers its local builds: with `2.6.0`,
  `torch 2.6.0+cu124` is affected. The evidence names the release
  ([ADR-0072](adr/0072-local-builds-of-python-releases.md)).
- **Risk.** Each finding gets a risk level (`critical`, `high`, `medium`,
  `low`, `informational`, `unknown`) from the rules of
  [`risk-model/v0`](risk-model.md): the most severe CVSS rating of its
  advisory records (computed from the published vectors; for a record
  without a vector, the rating that GitHub states in words), raised to
  `critical` for a malicious package, to at least `high` for a
  vulnerability in the CISA KEV catalog and to `critical` for known
  ransomware use. Without a KEV catalog in the database the finding says
  that KEV could not be checked. Findings are listed most urgent first.
- **Ecosystems that are not matched.** Container image references have no
  advisory source. These packages are listed under `not_matched`; they do
  not require data in the database, and the scan says nothing about their
  safety.
- **Findings.** The [policy](policy.md) decides which findings fail the
  scan with exit code `1` (`POLICY_FAIL`, one reason per failing rule):
  malicious packages, KEV entries, high and critical risk, and findings
  without a severity. Medium and lower risk is a warning.
- **Unknown versions.** Dependencies whose version the files do not
  determine (ranges in a manifest without a lockfile, git or URL sources)
  are not compared. Those with advisories are listed under `not_checked`.
  The same holds for GitHub Actions pinned to a commit or to a name that
  can move. This does not change the exit code.
- **Packages from other sources.** Advisories are about the packages of the
  public registry. When a lockfile or requirements file obtains a package
  from git, another registry or a path, an affected version is still a
  finding, with a lower confidence and the source in its evidence. A version
  outside the affected ranges proves nothing for such a package, so its
  advisories are listed under `not_checked` with the source; the exit code
  does not change. Well-known public mirrors count as the public registry
  ([ADR-0040](adr/0040-packages-from-other-sources.md)). Declare your own
  mirror under [`public_mirrors`](#public-mirrors).
- No finding does not prove that a package is safe: only known, published
  advisories are matched.
- A scan without any package does not open the database.

### Upgrade suggestions

For every package with a vulnerability or malware finding, `scan` and
`explain` say to which version to upgrade, or why they cannot. The
suggestion never changes the exit code. The reasons behind the rules are in
[ADR-0042](adr/0042-upgrade-suggestions.md).

**The version.** Only fixed versions that the advisories publish are
considered; no other version is ever named. The minimum safe version is the
lowest one above the installed version that no advisory in the database
affects, including advisories that do not concern the installed version, and
that the release index does not show as missing or yanked. The suggested
version must also pass the [release cooldown](#release-cooldown):

| `status` | Meaning |
| --- | --- |
| `recommended` | No advisory affects the version, and it is older than `minimum_release_age`. |
| `age_unknown` | No advisory affects the version, but its age was **not checked**, for example because the database has no release index for the ecosystem (npm has none) or the cooldown is turned off. |
| `waiting` | Every usable version is too new. `available_after` says when the first one is old enough. |
| `no_fix` | No fixed version above the installed one is published. An advisory that only names the last affected version is such a case. |
| `commits_only` | Only commits with the fix are published, no version. |
| `none_usable` | Every fixed version was rejected; the reasons are listed. |
| `advisory_data_incomplete` | The database lacks advisories of the ecosystem, so no version can be judged. |
| `other_source` | The file takes the package from git, a local path or an unreadable source. Its version number does not tell whether the fix is included. |
| `undecided` | The versions of the package cannot be ordered. |
| `malicious` | The installed version is malicious. Follow the [guidance](#malicious-packages); an upgrade does not undo what it did. |

A version for which an advisory cannot be evaluated is rejected too, because
a scan of it would end with exit code `3`.

**The command.** It is meant for a shell in the directory of the lockfile,
and keeps the install scripts of packages from running where the package
manager has an option for that:

| File | Command |
| --- | --- |
| `package-lock.json`, `npm-shrinkwrap.json` | `npm install X@V --ignore-scripts` |
| `pnpm-lock.yaml` | `pnpm update [--recursive] X@V --ignore-scripts` |
| `yarn.lock` (Yarn 1) | `yarn upgrade X@V --ignore-scripts` |
| `yarn.lock` (Yarn 2 and later) | `yarn up X@V --mode=skip-build` |
| `bun.lock` | `bun add X@V --ignore-scripts` |
| `package.json` without a lockfile | `npm pkg set "dependencies.X=V"`, whichever package manager the project uses |
| Requirements files | `pip install --only-binary :all: X==V`; change the pin in the file as well |
| `poetry.lock` | `poetry add X==V --lock [--group G]` |
| `uv.lock` | `uv lock --upgrade-package X==V --no-build` |
| `Pipfile.lock` | `pipenv upgrade X==V [--dev]` |
| `go.mod` | `go get X@V` |
| `Cargo.lock` | `cargo update X@OLD --precise V` |

- The command for a `package.json` changes the version there and installs
  nothing. There is none when `devEngines` makes npm refuse to run, or when an
  override asks for another version (`overridden`). See
  [ADR-0073](adr/0073-upgrade-command-without-a-lockfile.md).
- The commands for Poetry, uv, Pipenv and Cargo only change files. Building
  or installing afterwards runs the build scripts of the packages as usual.
- Poetry and Pipenv have no option that prevents the build script of a
  package without a wheel from running while they read its dependencies.
- The commands add the exact version to the manifest or keep its range,
  depending on the package manager. Review the change before committing it.
- There is no command when it could do something else than intended:
  transitive packages (the direct dependencies that bring them in are named
  instead), packages that the manifest next to the lockfile does not declare
  or declares in a special form, several versions in one lockfile, replaced
  Go modules, GitHub Actions, PDM, and names or versions with characters
  that a shell or the package manager could read as something else.

- The same package can be a direct dependency in one file and a transitive
  one in another. Every file gets its own suggestion, and the command follows
  the `relationship` in that file.
- The files are also judged one by one when one takes the package from the
  public registry and another from a private one. The release index describes
  the public registry only, so for the second file the age and the existence
  of the version are not checked (`other_registry`).

**Whether the version exists** is checked with the release index in the
database, never with the network (`checks.exists`):

- crates.io: the index lists every version. A version that is missing is not
  suggested (`not_listed`).
- Go and PyPI: the index lists recent releases only. A version in it exists;
  for any other the report says that this was not checked.
- npm and other ecosystems have no index: not checked.

`exists_as_of` says how old that knowledge is.

**Whether the version was yanked**, that is withdrawn by its publisher, is
checked in the same way (`checks.yanked`):

- crates.io: a version that was yanked when the index was made is not
  suggested (`rejected_versions[].reason` is `yanked`). A version yanked
  after `exists_as_of` is not noticed.
- Other ecosystems: `not_checked`, with the reason in `yanked_reason`. The
  same holds for a crates.io index that an older version of antguard wrote
  (`not_recorded`), until `db update` reads the next dump.

**Not checked:** the provenance of the version, and whether it is compatible
with the project. Test the upgrade and scan again.

### Malicious packages

For every malicious package (`MAL-...`) the report adds guidance:

- since when the version is in the committed lockfile, read from the git
  history without running git, or "unknown" with the reason (shallow clone,
  uncommitted file, limit reached). The history of a linked worktree or
  submodule is read when its git directory points back to it
  ([ADR-0049](adr/0049-worktrees-and-submodules.md));
- the environments that may be affected;
- the kinds of secrets to rotate, concluded from the advisory text, or a
  list labelled as general when the text names none;
- installed copies of an npm or PyPI package in `node_modules`,
  `site-packages` and similar directories below the scan target, with their
  versions, and what was not looked at;
- whether the hash in the lockfile is that of the malicious package file, if
  the advisory records one;
- files in the scan target that match hashes, paths or workflow names
  recorded in the advisory or in a cited public report. No match is not
  evidence of safety.

**The same file under another name.** The hashes in the lockfiles are also
compared with every package file that an advisory in the database records as
malicious, whatever the package is called. If a package has the hash of such a
file and the advisory is about a package with another name, that is a
malicious package: the scan fails with exit code `1` (rule `block-malware`).
The finding names the advisory and the recorded file. If the name is the same,
the match is information: a listed version is a finding already, and a version
that the advisory does not list is shown for you to check.

- Compared are sha512, sha256, sha1 and md5, each only with its own kind, of
  npm, PyPI and the other ecosystems whose lockfiles record the hash of the
  published file. That includes declared files without a known version, such
  as a URL with a hash in a requirements file.
- Not compared: checksums of Yarn 2 and later (of a converted archive), Go
  module hashes, container images and GitHub Actions. The line
  "Package hashes" and the field `package_hashes` count the other packages
  without a hash that can be compared.
- No match is not evidence of safety: about 3 in 100 malicious package
  advisories record a hash, and one changed byte gives another hash.
  Withdrawn advisories do not count.

See [ADR-0071](adr/0071-package-hashes-across-names.md).

The guidance is information only: it adds no findings and never changes the
exit code. The scan shows the first 5 packages in short form; `antguard
explain MAL-...` shows everything, also when the package is no longer in the
project. What to do is described in
[responding to a malicious package](incident-response.md), the limits in
[ADR-0028](adr/0028-compromise-guidance.md) and
[ADR-0066](adr/0066-installed-copies-and-package-hashes.md).

A scan that finds no malicious package in the manifests and lockfiles does not
look at installed packages. After you removed one from the lockfile, run
`antguard explain MAL-...` to see whether a copy is left.

### Release cooldown

A package version published less than `minimum_release_age` ago (default
`3d`) is a finding of rule `AG-REL-001` and fails the scan with exit code
`1` (`POLICY_FAIL`). The publication times come from the local
[release index](#release-index); the scan does not ask a registry, unless
`--registry-lookup` allows it to [ask about npm packages](release-cooldown.md#npm).
Versions whose age is unknown, for example because the ecosystem has no
release index, are listed as not checked by the cooldown; they do not change
the exit code and did not pass it. A release index older than 24 hours fails
the scan in CI and air-gapped mode (`DB_STALE`). The JSON report has the
findings in `findings` and the rest in the `release_cooldown` object. See
[release cooldown](release-cooldown.md) for the outcomes, the emergency exemption and its current limitation, and
the equivalent settings of package managers.

### Lockfile integrity

`scan` also checks what lockfiles record about the source and the hash of
each package, to find a lockfile that was changed to install something
else under a familiar name. The checks read files only.

| Rule | Finding | Level |
| --- | --- | --- |
| `AG-LOCK-001` | downloaded from a host that is not a configured registry, or from a source that cannot be read with certainty | high |
| `AG-LOCK-002` | installed from a version control repository | medium with a commit, otherwise high |
| `AG-LOCK-003` | fetched without encryption (`http://`, `git://`) or without verifying the server (`--trusted-host`, `verify_ssl: false`) | high |
| `AG-LOCK-004` | no usable hash although the format records one; one finding for the file when most of its entries have none | medium |
| `AG-LOCK-005` | the file, a settings file of npm, pnpm, Yarn or Bun, or a table of uv, Poetry, PDM, Pixi, Hatch or Rye names a registry that is not configured | medium; high when registries are configured |
| `AG-LOCK-006` | the URL or file name belongs to another package or version, or a package is installed under a name for which a declaration asks for another package | critical |

- **Files.** `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
  `pnpm-lock.yaml`, `bun.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`,
  `Pipfile.lock`, `pixi.lock`, requirements files and `Cargo.lock`.
- **Registries.** The public registries are allowed by default. List your
  own under `registries` (see [configuration](#configuration)). The list
  replaces the default of that ecosystem. `https://pypi.python.org`, the
  former address of PyPI, counts as `https://pypi.org`.
- **Settings files of npm, pnpm, Yarn and Bun.** They never make a registry
  trusted: whoever can change the lockfile can change them too. They are read
  only to report the registries they name that are not configured in antguard.
  Such a report shows the scheme and the host of the URL and nothing else of
  the file, since it can hold credentials. A file that cannot be read is listed
  as not checkable, and so is a URL with an environment variable, which
  antguard does not expand. A file counts only for the lockfile of a package
  manager that reads it:

  | File | Lockfile | Settings |
  |---|---|---|
  | `.npmrc` next to the lockfile, for Yarn 1 also in a parent directory | npm, pnpm, Yarn 1, Bun | `registry`, `@scope:registry` |
  | `bunfig.toml` next to the lockfile | Bun | `registry` and `scopes` under `[install]` |
  | `.yarnrc` next to the lockfile or in a parent directory | Yarn 1 | `registry`, `"@scope:registry"`, `--registry`, `--<command>.registry` |
  | `.yarnrc.yml` next to the lockfile or in a parent directory | Yarn 2 and later | `npmRegistryServer`, also under `npmScopes` |
  | `pnpm-workspace.yaml` next to the lockfile or in the nearest parent directory, and the files it includes | pnpm | `registry`, `registries`, `namedRegistries` |
  | `.npmrc` next to that `pnpm-workspace.yaml` | pnpm | `registry`, `@scope:registry` |

  A `package.json` without a lockfile does not tell the package manager. When
  it declares an exact version, all of these files count, with "next to the
  lockfile" meaning next to the `package.json` or in the root of a workspace
  that lists it. When two files name different registries, both are
  reported. Only files inside the scanned directory are read: when a parent
  directory above it sends a private scope to another registry, scan from
  there, or list the scope under `internal_packages`.
- **Indexes of Python tools.** The same holds for the package indexes in
  `[[tool.uv.index]]` and the older options of uv, `[[tool.poetry.source]]`,
  `[[tool.pdm.source]]`, `[tool.pixi.pypi-options]`, `[[tool.rye.sources]]`,
  the variables that
  Hatch sets for pip and uv (`PIP_INDEX_URL`, `UV_INDEX` and similar), and in
  `uv.toml`, `pixi.toml` and `hatch.toml`. A project that takes wheels from
  `https://download.pytorch.org` gets a medium finding until that address is
  under `registries`.
- **Aliases.** npm, pnpm, Yarn and Bun can install a package under another
  name. The `package.json` files of the project decide whether that is
  intended: `npm:` specifiers, `overrides`, `resolutions` and catalogs, for
  pnpm also those in `pnpm-workspace.yaml` and the files it includes. A
  lockfile that says something else is a finding. An alias that only the
  lockfile shows, usually because a published package declares it
  (`string-width-cjs`), is listed as not checkable, with the name and the
  package behind it (the first five per file; `--verbose` shows up to 100).
- **Missing hashes.** A single entry without a hash is what a manipulated
  lockfile looks like, so it is a finding of its own. When more than half
  of the entries of a file have none, the file was written that way: it is
  one finding with the number of packages and up to five examples.
  Regenerate the lockfile to fix it.
- **Not checkable.** Some formats do not record a source (pnpm, Yarn 2 and
  later, Bun and poetry for the default registry) or a hash. Such entries
  are counted under "Not checkable" (`not_checked` in JSON) with the
  reason. They are not a pass and do not change the exit code.
- **Exit code.** The [policy](policy.md) judges these findings by level:
  high and critical fail the scan with `1` (`POLICY_FAIL`), medium ones,
  such as a git dependency pinned to a commit, are warnings.
- **Report.** In the JSON report the findings are in `findings` with
  `check` `lockfile_integrity`; the object of that name has `records` and
  `not_checked`. Credentials, query strings and fragments of
  URLs are never shown.

`antguard explain AG-LOCK-006` shows one rule with its findings.

See [ADR-0023](adr/0023-lockfile-integrity.md) for what each format records
and what the rules cannot detect,
[ADR-0053](adr/0053-packages-under-another-name.md) for aliases, and
[ADR-0054](adr/0054-package-manager-registries-and-missing-hashes.md) for the
configuration files and missing hashes.

### Dependency confusion

Declare the package names that only exist in your private registry, and
`scan` reports when a file takes one of them from a public registry, where
anybody can publish the name:

```yaml
# .antguard.yaml
internal_packages:
  npm: ["@acme", "acme-*"] # a scope, a prefix
  pypi: [acme-utils] # one name; also matches Acme_Utils
registries:
  npm:
    - https://registry.npmjs.org
    - https://npm.example.com/repository/internal
```

| Rule | Finding | Level |
| --- | --- | --- |
| `AG-DEPCONF-001` | an internal package is taken from a public registry | high |
| `AG-DEPCONF-002` | a public registry is searched as well as another one, for example with `--extra-index-url` | high |

- **Patterns.** A name, a prefix that ends with a separator and `*`, or for
  npm a scope. Patterns that are too broad (`*`, `acme*`) or not a valid
  name are configuration errors. Quote values that start with `@`. A pattern
  that matches no package is listed in the report: check its spelling.
- **Do not declare** names you publish publicly yourself, including private
  packages on npmjs.com.
- **Not known.** pnpm, Yarn 2 and later, Bun and poetry do not record the
  default registry, and a registry missing from `registries` cannot be
  judged. Such entries are listed as "Registry not known" (`not_checked` in
  JSON). They are not a pass and do not change the exit code.
- **Without a lockfile.** A `Cargo.toml` takes crates from crates.io unless
  it names another registry, whose URL is read from `.cargo/config.toml`
  inside the scanned directory. A Pipfile entry is judged by the
  `[[source]]` that its `index` names, and by all of them without one. The
  indexes that a project declares for uv, Poetry, PDM, Pixi, Hatch or Rye count
  in the same way, together with PyPI unless one of them replaces it. What these
  files leave open, such as a registry that is not defined or a crate with a
  `[patch]`, is listed as not known. See
  [ADR-0058](adr/0058-registries-named-by-manifests.md).
- **Mirrors.** A registry under [`public_mirrors`](#public-mirrors) counts
  as public here, also when `registries` lists it.
- **Not covered.** Go modules: set `GOPRIVATE` instead.
- **Report.** In the JSON report the findings are in `findings` with
  `check` `dependency_confusion`; the object of that name says what was
  examined. Whether a finding
  fails the scan is decided by the [policy](policy.md); by default both rules
  fail it. One version can be accepted for up to 90 days with an
  [exception](policy.md#settings).

See [ADR-0027](adr/0027-dependency-confusion.md) for the details and limits.

### CI hardening

`scan` checks the workflows in `.github/workflows` and composite actions for
settings that make an attack on the pipeline easier. The findings are
weaknesses of the configuration, not known vulnerabilities.

| Rule | Finding | Level |
| --- | --- | --- |
| `AG-CI-001` | an action or reusable workflow is not pinned to a full commit SHA | medium; low for actions of GitHub itself |
| `AG-CI-002` | an action has an advisory, but its ref does not say which version it is | listed as not checked; an affected version is a vulnerability finding |
| `AG-CI-003` | `pull_request_target`, `workflow_run` or `issue_comment` checks out and runs the code of a pull request with access to secrets or a writable token | high; medium when the file does not settle it; low when `actions/checkout` refuses forks |
| `AG-CI-004` | `permissions` is not set, or is `write-all` | low or medium |
| `AG-CI-005` | text that an outsider can choose, such as the title of an issue, is pasted into a script | high; medium when the file does not settle it |

- **Certain or possible.** When a condition, an environment or an earlier
  check may keep outsiders out, or the file does not show enough, the finding
  has a lower level and says why (`certainty` and `reason` in the evidence).
  For `AG-CI-003` such a check counts before the checkout and between the
  checkout and the build, but not after code of the pull request has run. A
  condition that an outsider passes, such as one that only excludes a bot,
  does not count there. For `AG-CI-003` and `AG-CI-005`, a check in another
  job does not count when the job runs anyway, as with `if: always()`. Add the
  result to the condition:
  `always() && needs.check.result == 'success'`. The same applies to a step
  with such a condition after a check in its own job:
  `always() && steps.check.outcome == 'success'`. A check with
  `continue-on-error: true` does not count either, and neither does one in
  another job with `continue-on-error: true`: GitHub reports that job as
  `success` to the jobs that need it
  ([ADR-0056](adr/0056-checks-before-a-build.md)).
- **Lockfile.** Actions recorded in `.github/workflows/actions.lock` count as
  pinned. Calls of reusable workflows are not covered by that file.
- **Not checked.** The report lists what the rules could not decide, for
  example whether a pinned commit really belongs to the named repository and
  not to a fork of it. This is not a pass and does not change the exit code.
- **Comments.** Anybody can start an `issue_comment` workflow, and
  `actions/checkout` does not refuse forks there. A check of
  `author_association` makes the finding medium, not absent: it limits who
  comments, but other code can be pushed before the checkout
  ([ADR-0048](adr/0048-checkout-after-a-comment.md)).
- **Not covered.** Caches, artifacts and self-hosted runners.
- **Report.** In JSON the findings are in `findings` with `check`
  `ci_hardening`; the object of that name says what was examined. Whether a
  finding fails the scan is decided by the [policy](policy.md): by default
  high fails, lower levels are warnings.

See [ADR-0035](adr/0035-ci-hardening-rules.md) for the details and limits.

### Supported formats

- Go modules: `go.mod` and `go.sum`, see [Go modules](#go-modules).
- Container images: `Dockerfile`, `Containerfile`, `Dockerfile.*`, `*.Dockerfile` (and the same for Containerfile, in any letter case; `.dockerignore` files and source or documentation files such as `dockerfile.go` or `Dockerfile.md` are not Dockerfiles), `docker-compose*.yml`/`.yaml`, `compose.yml`/`.yaml` and `compose.*.yml`/`.yaml`. The images a project refers to are reported as packages of the `container-image` ecosystem with a `pkg:docker` Package URL: base images (`FROM`), images files are copied from (`COPY --from`) or mounted from during a build (`RUN --mount=from=`), the Dockerfile frontend of a `# syntax=` directive, and the `image` of each Compose service. The registry, repository, tag and digest are kept; a digest is recorded as the integrity value. A reference without tag and digest means `latest` and, like an explicit `latest`, is marked unresolved because it names no particular release. Build stages, `scratch` and Compose services that are built from source (`build:`) are first-party. Images of the stages the last stage is built on are production, images of other stages it uses are dev, mounted images and the frontend are dev, and stages it does not use have an unknown scope. Variables are substituted only from `ARG` defaults before the first `FROM` and from `${VAR:-default}` fallbacks; a reference that depends on a build argument without a default or on an environment variable is listed as unresolved, never given an invented tag. `.env` files are not read. Image contents are not scanned and no advisory source exists for images yet. Files the builder would reject or that cannot be read with certainty (unknown instructions or flags, a custom `# syntax` frontend, a `FROM` or `COPY --from` naming a later stage, an invalid reference, duplicate YAML keys) fail to parse. See [ADR-0020](adr/0020-container-image-references.md).
- GitHub Actions: workflows (`.github/workflows/*.yml`/`.yaml`) and actions (`action.yml`/`.yaml`), see [GitHub Actions](#github-actions).
- npm: `package-lock.json`, `npm-shrinkwrap.json` (lockfile versions 1, 2 and 3), `package.json`. Workspaces and linked local packages are first-party; their dependencies are direct. Dev, optional and peer scopes, aliases (`npm:`), git, tarball and bundled dependencies are handled, and each package keeps its `resolved` and `integrity` values. A `package.json` next to a lockfile (of any package manager) or inside a workspace adds nothing. Without a lockfile, a direct dependency with an exact version (`"3.0.5"`, also `"=3.0.5"`, `"v3.0.5"` and `"npm:name@3.0.5"`) is a package that is matched like one of a lockfile: it is the version that the file declares, and nothing shows what is really installed. Every other direct dependency is reported with the declared range as version and marked unresolved (low confidence); versions are never guessed. An exact version also stays unresolved when something in the project can replace it: a different version in `overrides`, `pnpm.overrides`, `resolutions` or `pnpm-workspace.yaml` and the files it includes (of the project or of the workspace it belongs to), a workspace member with the same name, or such a file that cannot be read. Transitive dependencies are not known without a lockfile. Lockfile version 1 reads the `package.json` next to it for the direct dependencies.
- pnpm: `pnpm-lock.yaml` (lockfileVersion 5.4, 6.0 and 9.0, written by pnpm 7 to 10), reported as npm packages. Workspace members (`importers`), `link:` dependencies and `file:` directories are first-party; their dependencies are direct, with the scope of the declaration. A package installed with different peer dependencies is one package with the edges of every variant. Aliases are reported under the real name, git and tarball dependencies keep their origin and integrity, and a version that is not exact is kept as recorded and marked unresolved. A lockfile that starts with a separate document for the configuration dependencies and the package manager is read in full; those are dev dependencies. A Node.js, Bun or Deno runtime that pnpm installs (`node@runtime:24.1.0`, with one archive per platform) is not an npm package: it is listed under `unresolved` with the servers of its archives and is not checked for vulnerabilities, which does not change the exit code. Other lockfile versions, duplicate keys, YAML anchors, aliases and tags, and unknown resolution kinds make the file fail to parse. A `package.json` in a directory that a `pnpm-lock.yaml` higher up lists as a workspace member or local directory adds nothing. See [ADR-0015](adr/0015-pnpm-lockfile.md).
- Bun: `bun.lock` (lockfileVersion 0 to 3, the text lockfile written by Bun 1.1.39 and later), reported as npm packages. The root, workspace members, `file:` and `link:` directories are first-party; their dependencies are direct, with the scope of the declaration. Dependencies are resolved like Bun does: a copy nested under the dependent's install path (or under a member's name) wins over the hoisted one. Aliases are reported under the real name; git, GitHub and tarball dependencies keep their resolution as version, are marked unresolved and keep their origin (commit or URL) and integrity; packages shipped inside another package are marked bundled. Trailing commas are accepted; comments, other lockfile versions, unknown fields, duplicate keys, unknown resolution kinds and production or dev dependencies that no entry describes make the file fail to parse. A `package.json` in a directory that a `bun.lock` higher up lists as a workspace or `file:` directory adds nothing. The binary `bun.lockb` is not read: it is reported as unsupported (exit code 3); run `bun install --save-text-lockfile` to write a `bun.lock`. See [ADR-0019](adr/0019-bun-lockfile.md).
- Rust (crates.io): `Cargo.lock` (versions 1, 2, 3 and 4) and `Cargo.toml`. Local path crates (the root package, workspace members, path dependencies) are first-party; the crates they depend on are direct. The `Cargo.toml` next to the lockfile, the workspace members and their path dependencies give the scopes: `[dev-dependencies]` is dev, an optional dependency is optional, `[dependencies]` and `[build-dependencies]` are production, also per target. Dependencies with `workspace = true` are looked up in the workspace the crate belongs to, which may differ from the one of the lockfile; if its root cannot be read inside the scanned directory, they are listed as unresolved and the affected scopes count as production. Each package keeps its `source` and `checksum`; crates from git or another registry carry a `vcs_url` or `repository_url` qualifier. A `Cargo.toml` next to a `Cargo.lock` or inside a locked workspace adds nothing; a member can also name that workspace with `package.workspace`. Without a lockfile its dependencies are listed as unresolved; only an exact `=x.y.z` crates.io requirement counts as a package, and one that inherits from a workspace whose root cannot be read fails to parse (exit code `3`), as in Cargo. Binaries built with `cargo-auditable` are not read yet.
- PyPI: `requirements*.txt` and the other [names of requirements files](#pip-requirements-files) (pip), `poetry.lock`, `uv.lock` (schema version 1), `Pipfile.lock` (with `Pipfile`), `pdm.lock`, `pylock.toml` and `pylock.*.toml` (version 1.0), `pyproject.toml`, `setup.cfg` and `setup.py`. A `pyproject.toml` or `Pipfile` next to a lockfile provides the direct dependencies where the lockfile does not record them; without it they are reported as unknown, not guessed. A `Pipfile` next to a `Pipfile.lock` is read the same way: entries the lockfile does not record are still reported. A `pyproject.toml` is also read as a manifest: exact pins are packages, everything else is listed as unresolved. Left out are names that a `poetry.lock`, `uv.lock` or `pdm.lock` covering it records (next to it, or above it with an entry for its directory; a `pylock.toml` only next to it), dependencies that such a lockfile omits because no supported Python version needs them, and unpinned names that a requirements or Pipenv file next to it, or a requirements file in a `requirements` directory next to it, lists. A dependency missing from a stale lockfile is therefore still reported. It covers `[project]`, `[dependency-groups]`, `[tool.poetry]`, `[tool.pdm]` and `[tool.uv]`. Dependencies declared as `dynamic` are read from a lockfile resolved for the project or from the files named under `[tool.setuptools.dynamic]` or for the `hatch-requirements-txt` plugin. If only code knows them, the report lists `project.dependencies (dynamic)` as unresolved when another dependency file is next to it, and otherwise the file fails to parse (exit code `3`).
  - `[build-system] requires` (production) and the environments of Hatch, Pixi and Rye are installed separately from the project, so they are reported even when a lockfile of the project records a package of the same name. Most projects have such a build requirement without a pin; it is listed as unresolved and does not change the exit code. An exact pin is a package that is matched like any other. Conda packages of Pixi are not PyPI packages: they are listed as one unresolved entry for each table, such as `tool.pixi.dependencies (conda): numpy, python`, and are not checked. A `pixi.lock` (versions 4 to 7) next to the manifest replaces the entries that it has.
  - `hatch.toml`, `pixi.toml` and `tox.toml` are read like the tables of these tools in `pyproject.toml`. `uv.toml` and `[tool.uv]` can add build dependencies with `extra-build-dependencies`.
  - `tox.ini`, `[tox:tox]` in `setup.cfg` and `[tool.tox]`: `requires` and the `deps` of every environment are development dependencies. Conditions such as `py312:` are not evaluated and constraints are not applied. What cannot be read is listed as unresolved.
  - `noxfile.py` is code and is never run. If its text installs packages, the report lists `session.install (set by code)` as unresolved. See [ADR-0052](adr/0052-more-python-dependency-files.md).
  - `setup.cfg` is read like a `pyproject.toml`: `install_requires`, `extras_require`, `setup_requires` and `tests_require`, with `file:` references.
  - `setup.py` is code and is never run. If its text sets dependencies, the report lists `install_requires (set by code)` as unresolved when another file next to it probably lists them, and otherwise the file fails to parse (exit code `3`). A module of a package that only has this name declares nothing, when nothing that runs on import can lead to a call of `setup`. A `setup.py` that leaves this call to other code, such as `from build_helper import main; main()`, `runpy.run_path(...)` or an alias of `setup`, is reported in the same way as `setup through main() (set by code)`. See [ADR-0046](adr/0046-python-build-and-setup-files.md).
- Yarn: `yarn.lock` in the Yarn 1 format (`# yarn lockfile v1`) and the Yarn 2 and later format (`__metadata.version` 4 to 10, written by Yarn 2, 3 and 4), reported as npm packages. The lockfile does not record which dependencies the project declares, so the `package.json` next to it and those of the workspace members give the direct dependencies and their scope (dev, optional, peer). Workspaces (`workspace:` entries in Yarn 2; the directories matched by the `workspaces` field in Yarn 1) and `portal:`, `link:` and `file:` directories are first-party; their dependencies are direct. The `resolutions` field of the project and `catalog:` ranges from `.yarnrc.yml` are applied as Yarn applies them. Aliases are reported under the real name, also when Yarn 1 joins an alias and the package in one entry; an entry whose keys name different packages is reported for each of them. In the Yarn 2 format the version comes from the resolution, which is what Yarn installs. Patched packages are reported as the package they patch, and each package keeps its `integrity` or `checksum` and its `resolved` URL or resolution as recorded; a version that is not exact is kept and marked unresolved. Unknown lockfile versions and fields, duplicate keys, YAML anchors, aliases and tags, malformed lines and dependencies the lockfile does not describe make the file fail to parse. A `package.json` in a directory that a `yarn.lock` higher up lists as a workspace or local directory adds nothing. See [ADR-0018](adr/0018-yarn-lockfile.md).

**Unpinned dependencies.** A dependency declared without one exact version
(a range such as `requests>=2`, no version at all, a VCS or URL reference,
a local path, an editable install) has no known installed version. It is
never given an invented one: it is listed under `unresolved` with
confidence `low` and is not counted as a package. It is not a coverage
gap. pip `-r`/`-c` includes are followed only inside the target; an
include that is a URL, an absolute path, uses an environment variable or
leaves the target makes the file fail to parse.

**Coverage.** Every candidate file gets one status:

| Status | Meaning | Exit reason |
| --- | --- | --- |
| `scanned` | An adapter parsed the file. | none |
| `unsupported` | The file is a well-known manifest or lockfile (for example `bun.lockb`, `go.work`, `Gemfile.lock`, `.gitlab-ci.yml`) that no adapter supports yet, or a symbolic link with such a name. | `COVERAGE_UNSUPPORTED` |
| `parse_error` | An adapter failed on the file, timed out, panicked, or the file is larger than 64 MiB. | `PARSE_ERROR` |

A walk limit that was hit (more than 64 directory levels, more than one
million entries, a directory that cannot be read) is also a gap, with
reason `SCAN_ERROR`. Files that are neither handled by an adapter nor
well-known manifests are ignored.

### Pip requirements files

`requirements*.txt` is always read as a requirements file. Other common names
belong to other texts too, so their content decides:

- names with `requirement` in them and the extension `.txt`, `.in` or `.lock`,
  such as `dev_requirements.txt`, `requirements.in` or the
  `requirements-dev.lock` of Rye;
- every file with one of these extensions below a directory named
  `requirements`, such as `requirements/prod.txt` or `requirements/web/base.in`.

| Content | Result |
| --- | --- |
| Requirements | Read like a `requirements.txt`. |
| Looks like requirements, but cannot be read | Parse error, exit code `3`. A single exact pin (`name==1.0`), an option of pip such as `-r` or `--hash`, or a repository is enough to look like it, and so is a file of which half of the lines could be requirements. |
| Anything else, for example prose | Listed under `skipped` with reason `not_dependency_file`. The exit code does not change. |

**Any other `.txt` or `.in` file**, such as `deps/prod.txt`, is read as well
when its content leaves little doubt:

- it has an exact pin, a `-r` or `-c` with a file name, an index option, a
  repository or a hash, and at least half of the lines could be requirements;
- or it has a range of versions (`name>=2`) and every line could be a
  requirement;
- or its name or directory has `deps`, `dependencies` or `reqs` in it, and
  every line could be a requirement. Lists for other package managers, such as
  `deps/apt.txt`, are left out.

A file like that with a line that cannot be read is a parse error. All other
texts are ignored and not listed. A list of names without versions in a file
such as `install/names.txt` is therefore only found through a command.

**Files named by a command** are read whatever they are called: those that a
`RUN` instruction of a Dockerfile, or a `run` step of a workflow or composite
action, hands to `pip install -r` (also `pip download`, `pip wheel` and
`uv pip install`), `uv pip sync` or `pip-sync`. The commands are read as text
and never run.

- In a Dockerfile, `COPY`, `ADD`, bind mounts and `WORKDIR` say which file of
  the project is meant. The directory of the Dockerfile counts as the build
  context, or else the nearest one above it in which the file exists.
- In a workflow, names start at the root of the repository, or at the
  `working-directory`.
- A file that cannot be read is a parse error, exit code `3`. So is a symbolic
  link, as an unsupported file.
- When a name leads to no file, the report lists it as unresolved, and the exit
  code does not change: `-r /tmp/all.txt (not among the scanned files)`. The
  file can be made by an earlier command. The same goes for a name that depends
  on a variable, a URL (never fetched), and a file that is excluded.
- Constraints that the command names with `-c` or `--constraint` install
  nothing, so their packages are not reported. They give a version to what the
  requirements files of the same command leave open. When another command
  installs such a file without them, the requirement stays unresolved as well.
- `ONBUILD` instructions count for the stages of the file that are based on
  theirs. Without such a stage, the file is looked for in the same project.
- Scripts that the command calls, Compose files and other CI systems are not
  followed.

If a text is taken for requirements, exclude it with
[`scope.exclude`](#configuration).

- **Constraints.** A file with `constraints` in its name, or in a directory of
  that name, only limits versions. When its content decides as above, it adds
  no packages by itself; it applies where another file or a command names it with `-c`.
- **Includes.** A file that another one includes with `-r` is read on its own
  as well. Its packages are counted once.
- **Scope.** The name of a file does not set the scope: packages from
  `requirements/dev.txt` are reported as production, like those from
  `requirements-dev.txt`.
- **Inputs of pip-tools and uv.** An entry of an `.in` file is left out when the
  compiled file next to it has the package. What the compiled file lacks is
  reported, and so is an exact pin when the other file was not compiled from
  this input.

See [ADR-0051](adr/0051-names-of-requirements-files.md),
[ADR-0052](adr/0052-more-python-dependency-files.md) and
[ADR-0061](adr/0061-requirements-files-named-by-commands.md).

### GitHub Actions

Every `uses:` of a step (also inside `parallel`) and of a job (a reusable
workflow), in workflows and composite actions, is reported with its file and
line. Nothing is looked up in the network.

- `owner/repo/path@ref` is the package `pkg:github/owner/repo@ref`: GitHub
  fetches the whole repository at that ref, so actions in several
  directories of one repository are one package. Letter case of owner and
  repository does not matter.
- `packages[].ref_kind` in JSON says what is known about the ref from the
  file alone:

  | `ref_kind` | Ref |
  | --- | --- |
  | `commit` | A full commit SHA (40 characters). The only kind that cannot be moved. |
  | `possible_short_commit` | 7 to 39 hexadecimal characters: looks like a shortened SHA, but can be a tag or branch. |
  | `tag`, `branch` | Says so itself: `refs/tags/...`, `refs/heads/...`. |
  | `tag_or_branch` | A name such as `v4` or `main`. Only the repository knows which of the two it is, so it is not guessed. |
  | `other` | Another `refs/...` name. |

- A ref that names no particular release (`v4`, `main`, a branch) is marked
  `unresolved`.
- `docker://image` is a container image package. So are the images of a job
  (`container:`), of its `services:` and of a Docker action (`runs.image`).
  The contents of images are not scanned. An empty image means no container.
  Registry credentials are not read into the result.
- An image with values of a matrix (`${{ matrix.image }}`,
  `postgres:${{ matrix.version }}`) is reported once for each value that the
  file lists, with `include` and `exclude` applied like GitHub does. Note
  that GitHub reads `3.10` without quotes as the number `3.1`. When a part
  of the matrix is computed (`fromJSON(...)`, `inputs`, `outputs`), the known
  images are reported and the image is also listed under `unresolved`,
  because there can be others. The same holds for a matrix with more than
  4,096 combinations. Every other expression is only listed under
  `unresolved`; when only the tag or digest is an expression, with the image
  name. See [ADR-0047](adr/0047-static-matrix-images.md).
- `runs.image` can also name a Dockerfile. It is your own code when the scan
  reads that file; otherwise the path is listed under `unresolved`.
- `./path` and `$/path` are your own code. When the target is not among the
  scanned files, for example because the workflow checks out another
  repository first, the reference is listed under `unresolved`.
- YAML anchors and aliases are supported. A file fails to parse (exit `3`)
  when GitHub would reject what it uses: a reference without `@ref`, an
  expression in `uses` or `runs.image`, an invalid image, duplicate or merge (`<<`) keys, or a `uses` below a
  key that antguard does not know.
- **Advisories.** An action used by a complete version (`v45.0.7`) is
  compared with the advisories of the ecosystem `GitHub Actions`, which every
  project that uses an action needs in its database:
  `antguard db update --source osv-direct --ecosystem "GitHub Actions"`.
  Without them the scan exits with `3` (`DB_MISSING`). Letter case, the `v`
  and `refs/tags/` do not matter, and an advisory about one action of a
  repository (`owner/repo/path`) applies only where that action is used.
- **Not checked.** For an action pinned to a commit, or to a name that can
  move (`v4`, `main`), the release is not known. When advisories exist for
  it, it is listed under `not_checked`; the exit code does not change. A
  comment next to a commit (`# v4.1.1`) is shown as `version_comment`. It is
  not verified and decides nothing. Look the commit up in the repository and
  compare its release with the advisory yourself.
- **Limits.** The scan trusts the name of a release tag; it does not see that
  a tag was moved. What the used actions use themselves is not reported.

See [ADR-0030](adr/0030-github-actions-references.md) and
[ADR-0038](adr/0038-github-actions-advisories.md).

### Go modules

`go.mod` is the build list. Every `require` is one package; a requirement
without an `// indirect` comment is direct, one with it is transitive.
go.mod records no edges between modules, so transitive Go packages have no
dependency path.

- `replace` directives are applied: a module replaced by another module
  version is reported as the replacement, because that is the code that is
  built. A module replaced by a local directory is first-party code
  without a version and is not reported; its own `go.mod` is scanned if it
  is inside the scan target.
- A requirement on an excluded version, a version that is not a canonical
  module version (`v1.2` is a query for the go command), and conflicting
  replacements are parse errors (exit `3`): resolving them needs the
  network.
- Since go 1.17, go.mod lists every module of the build. For a go.mod that
  declares an older go version, or none, the modules that only
  dependencies need are taken from `go.sum`: every module with a content
  hash that go.mod does not require is reported as transitive, at its
  highest hashed version. This can include modules that are only needed by
  tests of dependencies. Such a go.mod with requirements but without a
  go.sum next to it is a parse error.
- `go.sum` otherwise contributes no packages, because it also lists module
  versions that are not built. It is still validated, and a `go.sum`
  without a `go.mod` next to it is a parse error.
- `go.work` is not supported yet.

**Fail-closed.** Any gap exits with code `3`. `--allow-partial` accepts
unsupported files and walk limits for emergencies: they no longer cause
exit code `3`, but they stay listed, the text summary prints a warning and
the JSON report carries `"allow_partial": true` and `"complete": false`.
A file that failed to parse always exits with `3`, also with
`--allow-partial`: fix or remove it.

**Acknowledging an unsupported file.** Instead of `--allow-partial`, an
unsupported file can be accepted one path at a time in the configuration
file, with a reason and an expiry:

```yaml
# .antguard.yaml
scope:
  acknowledge_unsupported:
    - path: legacy/Gemfile.lock      # relative to the scanned directory
      reason: Ruby is not supported yet
      expires: 2027-03-15            # or an RFC 3339 time
```

- `path` names exactly one file, relative to the scanned directory, with
  forward slashes and the same letter case as on disk. Patterns, absolute
  paths and `..` are rejected.
- `reason` and `expires` are required. A date means 00:00 UTC of that
  day: on the day itself the file is a gap again and the scan exits with
  `3`. An expiry more than 90 days after the scan is a configuration
  error (exit `2`, `CONFIG_INVALID`), so every accepted gap is reviewed
  at least every 90 days.
- Only files with status `unsupported` can be acknowledged. Files that
  failed to parse and walk limits still exit with `3`.
- An acknowledged file stays in the report: the coverage is shown as
  incomplete with the number of acknowledged gaps, and the text summary
  lists each acknowledged file with its reason and expiry. Entries that
  do not apply (no such file, a file that failed to parse, a file that
  was scanned) are listed too.
- Acknowledgements are read from the configuration file only, never from
  environment variables or flags.

**Excluding a path.** A file that is broken on purpose, such as a test
fixture, or that belongs to another tool can be left out of the scan:

```yaml
# .antguard.yaml
scope:
  exclude:
    - path: testdata/broken/         # a directory ends with a slash
      reason: Malformed lockfiles for the parser tests
      expires: 2027-03-15
    - path: tools/action.yml         # one file
      reason: Not a GitHub action, the tool only uses the same file name
      expires: 2027-03-15
```

- `reason` and `expires` are required and work as for acknowledgements: at
  most 90 days ahead, and on the day itself the path is scanned again, so a
  broken file exits with `3` again.
- `path` is one file, or one directory with everything below it. It is
  relative to the scanned directory, with forward slashes and spelled
  exactly as on disk, on every system. Whatever stands for the whole project
  (`.`, `/`, `*`, `**`), other patterns, `..`, absolute paths, duplicates and
  a path inside another entry are configuration errors (exit `2`).
- When exclusions leave no scanned file, the scan exits with `3`
  (`SCOPE_EMPTY`), also with `--allow-partial`.
- Excluded files are not read and contribute no packages and no findings.
  The report lists every entry with the names of the manifests and lockfiles
  it left out, and never calls the coverage complete.
- For other files an excluded file does not exist. A `package.json` whose
  lockfile is excluded reports its declared ranges, a workflow that uses an
  excluded local action lists it as unresolved, and a requirements file that
  includes an excluded one fails to parse. The report names the scanned files
  that refer to an excluded path. Dependencies of an excluded workspace
  member are still reported when a scanned lockfile records them.
- Entries that do not apply are listed: expired, nothing with this path
  (with a hint when only letter case or Unicode form differs), a directory
  written without a slash or a file with one, or no manifest or lockfile
  there. An entry for a symbolic link covers the link, never its target.
- The search for traces of a malicious package
  ([incident response](incident-response.md)) still looks at excluded paths,
  and the report says so. It only adds information.
- `antguard explain` and `antguard why` apply and show the same exclusions.
- Exclusions are read from the configuration file only. Whoever can change
  that file can hide dependencies, so review it like code.

See [ADR-0036](adr/0036-scope-exclusions.md).

**An empty directory** (or one without any manifest or lockfile) exits
with `0` and the summary says that nothing was scanned.

**Safety.** The scanned directory is treated as untrusted:

- All reads go through a handle confined to the target directory, so
  `../` paths and absolute symbolic links cannot reach other files.
- Symbolic links are never followed, also when they point inside the
  target. They are listed under `skipped` with reason `symlink`.
- Named pipes, sockets and devices are never opened (`not_regular`).
- `.git`, `.hg`, `.svn` and `node_modules` are not walked
  (`ignored_dir`): lockfiles, not installed copies, are the source of
  truth.
- No project code and no package manager is ever run.
- File names are printed quoted when they contain control characters.

**Output.** The text report starts with what was scanned (files, packages,
coverage, database), then lists the coverage gaps and the findings of every
check (the first 20 of each list; all with `--verbose`), and ends with a
summary:

```text
Summary:
  ✖ critical 1  ▲ high 1  ● medium 1  ○ low 0
  Malicious packages    : 0
  Known vulnerabilities : 1
  Exploited (CISA KEV)  : 1 (used by ransomware: 1)
  Fixed version exists  : 1 of 1
  Reachability          : not analyzed
  Released < 3d ago     : 1
  Lockfile integrity    : 1
  Dependency confusion  : 1

✔ Scan completed: every file found was parsed.
✖ Findings: 4 (3 fail the policy, 1 warnings, 0 accepted by exceptions). This is not a clean result.
✖ Policy: FAILED (kev-block, kev-ransomware, release-cooldown, severity-threshold)

by:sumberdev · https://sumberdev.com
```

- The levels count the findings of all checks. Release cooldown findings
  have no risk level and are counted only under "Released < 3d ago".
- What was not checked is shown as `NOT CHECKED`, never as `0`: for example
  without a database, without a KEV catalog, or for versions of unknown age.
- The closing lines answer three separate questions: whether the scan
  completed, what it found, and whether the policy accepts that. A completed
  scan is not a clean result, and no finding is not proof of safety.
- Every level and status has a symbol and a word, so the report reads the
  same without colors (see [colors and terminals](#colors-and-terminals)).
- `--quiet` leaves out only the attribution line, and the
  [progress line](#progress).

`--output json` prints a JSON object:

| Field | Content |
| --- | --- |
| `schema_version` | Version of the format, `major.minor`. |
| `tool` | `name`, `version` and `commit` of antguard, `organization` and `url`. |
| `project` | `name`: the name of the scanned directory. |
| `target` | The scanned directory relative to the working directory, or only its name when it is elsewhere. |
| `scan` | `started_at` and `finished_at`. |
| `summary` | Coverage and matching: `files`, `scanned`, `unsupported`, `parse_errors`, `gaps` (also those accepted with `--allow-partial`; `parse_errors` are never accepted), `packages`, `direct`, `transitive`, `unresolved`, `acknowledged` (gaps accepted by an acknowledgement that has not expired; included in `gaps`), `excluded` (manifests and lockfiles left out by `scope.exclude`; in no other count; absent when 0), `compared` (packages compared by version), `advisories` (advisory records evaluated), `undetermined`, `git_ranges_set_aside` (the advisories in that list, once per package version), `not_checked`, `not_matched`. Findings of every check: `findings` (total), `by_risk` (every level) and `unrated`, `by_action` (`fail`, `warn`, `ignore`), `by_check`, `malicious`, `vulnerabilities`, `fix_available`, `exploited`, `exploited_ransomware`. A count that was not checked is `null`, never `0`. |
| `coverage` | `complete`, `allow_partial` and `files[]` (`path` relative to the target, `ecosystem`, `status`, `detail`, and for an acknowledged file `acknowledgement` with `reason`, `expires`, `expired`), sorted by path. |
| `database` | `status` (`not_needed`, `missing`, `incomplete`, `stale`, `fresh`), `sources[]` (`source`, `fetched_at`, `age_seconds`, `max_age_seconds`, `stale`) for the ecosystems in use, `licenses[]` of their data (`source`, `license`, `attribution`, `url`), `missing_ecosystems`, `enforced`, `kev_available` (`false` when the database has no KEV catalog or was not opened, so exploitation was not checked), `max_age_override`. |
| `packages[]` | Every package of the scan, sorted by Package URL: the fields of `package` below, `unresolved` (`true` when the version is not an exact release), `compared` (`true` when the version was compared with advisories; `false` is not a pass), `ref_kind` (only for [GitHub Actions](#github-actions)) and `locations[]`. |
| `findings[]` | The findings of every check, most urgent first and those without a risk assessment last: `id`, `kind` (`vulnerability`, `malicious`, `rule`), `check` (`advisory`, `release_cooldown`, `lockfile_integrity`, `dependency_confusion`, `ci_hardening`), `advisory_id` or `rule_id`, `aliases`, `package` (absent when a rule finding is not about a package version; `ecosystem`, `name`, `version`, `purl`, `scope`, `relationship`), `location`, `relationship` in the file at `location` (the one in `package` is for the whole project, where direct wins; absent when the file does not say), `fixed_versions` (released versions, as published; empty when the advisory only names a fixing commit), `fix_commits[]` (`repo`, `commit`: commits that fix the vulnerability in the source code, not versions to install; they do not set `fix_available`), `paths` (up to 5 dependency paths of package URLs), `evidence[]` (`kind`, `source`, `location`, `facts`, `observed_at`; kinds include `severity` for each CVSS entry, or with the type `publisher_rating` for a rating in words, and `exploitation` for a KEV entry), `confidence` (`package_identification`, `vulnerability_match`, `affected_version`, `reachability`, `remediation`), `risk` (`null` for release cooldown findings, which have no level; otherwise `level`, `model`, `rules`, `cvss_rating`, `publisher_rating` (stated in words for a record without a CVSS vector, not a score), `kev` with `date_added`, `due_date`, `known_ransomware_campaign_use`, `malicious`, `fix_available`, `evaluated_at`), `release` (release cooldown only: `status` `violation`, `exempt` or `excepted`, `label`, `published`, `age_seconds`, `emergency_exemption`) and `policy` (`action` `fail`, `warn` or `ignore`, `rules`, and for an exception `reason` and `expires`). |
| `remediations[]` | [Suggested upgrades](#upgrade-suggestions), one per package version and file: `package`, `location`, `relationship` in that file, `status`, `minimum_safe_version`, `target_version`, `change` (`major`, `minor`, `patch`), `available_after`, `checks` of the target (`advisories`, `release_age`, `release_age_reason`, `exists`, `exists_as_of`, `exists_reason`, `yanked`, `yanked_reason`, `provenance`, `compatibility`), `package_manager`, `directory`, `command` or `no_command_reason`, `notes[]`, `introduced_by[]`, `advisory_ids[]`, `finding_ids[]` and `rejected_versions[]` (`version`, `reason`, `advisory_ids`, `published`). |
| `release_cooldown` | What the [release cooldown](release-cooldown.md) examined: the setting, `indexes[]`, `registry_lookup` (absent unless the npm registry was asked: `registry` and the number of package names `sent`, `failed`, `withheld`, `cached`, `skipped`), `provenance_lookups[]` (the same for [provenance](release-cooldown.md#emergency-exemption), one per registry, in package versions and without `cached`), `summary`, `not_checked[]`, `not_checked_counts[]`, `not_applicable[]`. |
| `lockfile_integrity` | `records` (entries examined) and `not_checked[]`. |
| `dependency_confusion` | `declared[]`, `records`, `private_registry`, `other_source` and `not_checked[]`. |
| `ci_hardening` | What the [CI hardening](#ci-hardening) rules examined: `workflows`, `actions` and `not_checked[]` (`rule_id`, `reason`, `locations[]`). |
| `package_hashes` | The comparison of hashes in lockfiles with the [malicious package files](#malicious-packages) that advisories record: `checked` (`false` when no database was used), `hashes`, `packages`, `packages_without_hash`, `advisories` (those that record a hash), `advisories_unread` (those with a hash that could not be read), and `matches[]` (`package`, `location`, `algorithm`, `digest`, `advisory`, `recorded_ecosystem`, `recorded_name`, `file`, `same_name`, and `finding_id`, absent when the match is information only). |
| `compromise` | Guidance for [malicious packages](#malicious-packages); absent when none was found: `guides[]` (`advisories`, `package`, `finding_ids`, `lockfiles[]` with `status`, `reason`, `introduced`, `present_by`, `environments[]`, `secrets`, `behaviors[]`, `indicators` with `checked[]`, `matches[]` and `not_checkable`, `installed` with `searched` and `copies[]` (`path`, `name`, `version`, `status` `malicious`, `other_version` or `unknown`), `archives[]` (`path`, `status` `same`, `different`, `not_in_advisory`, `not_in_lockfile` or `not_comparable`, and the recorded file)), `general_secrets[]`, `search`, `installed_search` (`status`, `node_modules`, `site_packages`, `packages`, `unread`, `unread_paths[]`, `limit`), `removal_is_enough` (always `false`), `response_url` and `error`. |
| `not_matched[]` | Packages of ecosystems that are not matched with advisories: `ecosystem`, `name`, `version`, `purl`, `path`. |
| `undetermined[]` | Advisories that could not be evaluated: `advisory_id`, `aliases`, `package`, `issues`. |
| `git_ranges_set_aside[]` | One entry per package version with advisories that do not affect it by their ranges of releases and that also have a range of git commits, which was not evaluated: `package`, `advisories`. |
| `not_checked[]` | Dependencies whose advisories are open, because their version is not known or they do not come from the public registry: `ecosystem`, `name`, `declared`, `path`, `line`, `advisories`, and for [GitHub Actions](#github-actions) `ref_kind` and `version_comment` (what a comment next to a commit claims, not verified). For packages from other sources `source_kind` (`vcs`, `other_host`, `local`, `unreadable`) and `source`; `declared` is then the installed version. |
| `acknowledgements[]` | Every `scope.acknowledge_unsupported` entry in configuration order: `path`, `reason`, `expires` (RFC 3339), `status` (`applied`, `expired`, `parse_error`, `scanned`, `not_found`, `excluded`). |
| `exclusions[]` | Every `scope.exclude` entry in configuration order; absent when there are none: `path`, `reason`, `expires`, `status` (`applied`, `expired`, `not_found`, `wrong_type`, `no_effect`), `files[]` (`path`, `ecosystem`), `files_complete`, `used_by[]`, `similar_path`. |
| `public_mirrors[]` | Every `public_mirrors` entry; absent when there are none: `ecosystem`, `url`, `packages` (package versions that a file obtains from it). |
| `config_warnings[]` | [Ignored settings](#ignored-settings); absent when there are none: `code`, `file`, `name`, `suggestion`. |
| `skipped[]` | Paths that were not walked or read: `path`, `reason` (`symlink`, `ignored_dir`, `not_regular`, `depth_limit`, `entry_limit`, `unreadable`, `not_dependency_file`), `incomplete`, `detail`. |
| `unresolved[]` | Declared dependencies without a determined version: `ecosystem`, `name`, `specifier`, `kind` (`registry`, `vcs`, `url`, `path`), `source` (credentials removed), `editable`, `marker`, `path`, `line`, `confidence` (always `low`). |
| `policy` | `status` (`pass`, `warn`, `incomplete`, `fail`), `fail_severity`, `rules[]` (`id`, `action`, `findings`) and `exceptions[]` (`rule`, `package`, `reason`, `expires`, `status`: `applied`, `expired`, `unused`). See [policy](policy.md). |
| `exit` | `code` and `reasons[]` (`code`, `exit_code`, `message` naming the file or the policy rule). |
| `attribution` | `organization`, `url`, `text`; always present. |

The format is described by a
[JSON Schema](../api/scan-report.v1.schema.json); [`api/`](../api/README.md)
explains the versions and how to read a report. Later versions can add
fields: ignore those you do not know. Paths are relative to the target, and
the report contains neither the location of the project nor that of the
database.

A missing target, a target that is a file, more than one path or an
invalid `--output` value are usage errors (exit `2`).

## antguard explain

```bash
antguard explain <id> [path] [--output text|json] [--db-path <file>]
```

Explains how one advisory or finding concerns a project (default: the
current directory). `<id>` is an advisory identifier or any of its aliases
(`CVE-...`, `GHSA-...`, `PYSEC-...`, `GO-...`, `RUSTSEC-...`, `MAL-...`), or
the `id` of an advisory finding (`agf1-...`) from the JSON report of `scan`.
It can also be a rule of antguard (`AG-LOCK-...`, `AG-CI-...`,
`AG-DEPCONF-...` or `AG-REL-001`): the answer is what the rule reports, its
findings in the project and what it could not check. Only `AG-CI-002` and
`AG-REL-001` need the vulnerability database, and exit with code 3 when it
is missing.

For every affected package version it shows the aliases, the published
fixed versions with the lowest one above the installed version, the
evidence (affected range, package identity, advisory source, file), the
dependency paths as a tree, the risk context (level and rules, CVSS with
its vector and whether antguard computed the score, the rating stated by
GitHub for a record without a vector, CISA KEV with
ransomware use) and the five confidence dimensions. EPSS, reachability,
and provenance are not available yet and are shown as such. The
[suggested upgrades](#upgrade-suggestions) follow.

The JSON field `status` names the answer:

| `status` | Meaning | Exit code |
| --- | --- | --- |
| `affected` | At least one package version is affected. | `0` |
| `undetermined` | A named package is installed, but the advisory cannot be evaluated for its version. | `3` |
| `not_checked` | A named package is declared, but its installed version is not known. That includes GitHub Actions pinned to a commit or to a name that can move. Or it is installed from another source than the public registry, with a version outside the affected ranges. | `3` |
| `no_database` | The vulnerability database does not exist. | `3` |
| `unknown` | The identifier is neither in the database nor among the findings. It may still exist. | `3` |
| `withdrawn` | The advisory was withdrawn by its publisher. | `0` |
| `not_affected` | The installed versions are outside the affected ranges. This does not prove that they are safe. | `0` |
| `package_absent` | No scanned file names a package of the advisory. | `0` |
| `rule_findings` | The lockfile rule has findings. | `0` |
| `rule_no_findings` | The lockfile rule has none. What it could not check is in `lockfile_integrity.not_checked`. | `0` |

An explanation is not a policy verdict: the exit code is `0` also when the
project is affected. Use `antguard scan` to fail a build. Whatever the
status, the exit code is `3` when the answer cannot be trusted as complete:
a file was not read, or the database has no data for an ecosystem in use or
is stale in CI or air-gapped mode. Gaps acknowledged in the configuration
are accepted as in `scan`.

`--output json` prints `tool`, `target`, `query` (`input`, `kind`, `id`),
`status`, `advisories[]` (the database records), `kev[]`, `kev_available`,
`findings[]` (as in `scan`, plus `minimum_fixed_version`, `depth`,
`paths_total`, `paths_total_exact`), `remediations[]`, `undetermined[]`, `not_checked[]`,
`not_affected[]` (with `upper_bounds[]`, `git_ranges_set_aside[]` and `same_package_file[]`, the advisories that record the hash in the scanned file), `unnamed_dependencies`, `not_available[]`, `compromise`
(malicious packages only, as in `scan`), `lockfile_integrity` (rules only, as in `scan`), `database`,
`coverage` (`complete`, `files`, `scanned`, `gaps[]`, `skipped[]`, `exclusions[]`), `exit`
and `attribution`. The format is described by a
[JSON Schema](../api/explain-report.v1.schema.json).

## antguard why

```bash
antguard why <package> [path] [--output text|json]
```

Shows why a package is in a project: every version, the files it comes
from, whether it is direct or transitive, its scope and depth, and up to 10
dependency paths per version with the number left out. When a package is
direct in one file and transitive in another, every file is shown with its
own relationship. It needs no
database and says nothing about vulnerabilities.

`<package>` is a name (`lodash`, `@babel/core`), a name with a version
(`lodash@4.17.21`) or a Package URL (`pkg:pypi/requests`). A name is looked
up in every ecosystem, with the name rules of each: Python names are
normalized, other names must match exactly.

The JSON field `status` is `found`, `other_versions` (present, but not in
the version asked for), `declared_only` (declared without a version that
the files determine) or `not_found`. All of them exit with `0`; the exit
code is `3` when a file was not read. `--output json` prints `tool`,
`target`, `query`, `status`, `packages[]` (as in `scan`, plus `depth`,
`unresolved`, `locations[]` (`path`, `line`, `relationship` in that file),
`paths`, `paths_total`, `paths_total_exact`),
`other_versions[]`, `declared[]`, `unnamed_dependencies`, `coverage`, `exit`
and `attribution`. The format is described by a
[JSON Schema](../api/why-report.v1.schema.json).

In both commands, dependency paths come from the graph merged over all
files of the project. `paths_total_exact` is `false` when there are too many
paths to count; `paths_total` is then a lower bound. Text from advisories
and lockfiles is printed with control, ANSI and bidirectional characters
escaped.

## Global flags

| Flag | Meaning |
| --- | --- |
| `--config <file>` | Configuration file. Default: `.antguard.yaml` in the current directory, if it exists. A file in the scanned directory is not read; a warning names it. |
| `--lang en\|id` | Interface language. |
| `--ci` | CI mode: non-interactive output without colors; a stale vulnerability database fails the run (see [freshness](#freshness)). |
| `--airgapped` | Air-gapped mode: never use the network for the vulnerability database and enforce `db.max_age` (see [air-gapped mode](#air-gapped-mode)). |
| `--no-color` | Disable ANSI colors. |
| `-q, --quiet` | Log errors only. |
| `-v, --verbose` | Log informational messages. |
| `--debug` | Log debug messages. |
| `-h, --help` | Show help for a command. |
| `--version` | Print the version; only without a command. |

`--quiet`, `--verbose` and `--debug` are mutually exclusive. Logs are written
to stderr in `key=value` form and are meant for diagnostics; they are not
translated.

## Configuration

Settings are resolved from these sources. Later sources override earlier
ones:

1. Built-in defaults.
2. The configuration file: `--config`, else `ANTGUARD_CONFIG`, else
   `.antguard.yaml` in the current directory when it exists. A file named
   explicitly must exist. Files larger than 1 MiB are rejected.
3. Conventional environment variables: `CI` (`true`, `1`, `yes`, `y` or `on` enables CI mode)
   and `NO_COLOR` (any non-empty value disables colors).
4. `ANTGUARD_*` environment variables.
5. Command-line flags that were given explicitly.

| Key in `.antguard.yaml` | Environment variable | Flag | Default |
| --- | --- | --- | --- |
| `lang` | `ANTGUARD_LANG` | `--lang` | from the system locale |
| `ci` | `ANTGUARD_CI` (and `CI`) | `--ci` | `false` |
| `no_color` | `ANTGUARD_NO_COLOR` (and `NO_COLOR`) | `--no-color` | `false` |
| `log_level` (`error`, `warn`, `info`, `debug`) | `ANTGUARD_LOG_LEVEL` | `-q`, `-v`, `--debug` | `warn` |
| `db.mode` (`online`, `airgapped`) | `ANTGUARD_DB_MODE` | `--airgapped` | `online` |
| `db.max_age` (for example `7d`, `36h`, `1d12h`) | `ANTGUARD_DB_MAX_AGE` | none | not set: built-in limits |
| `minimum_release_age` (for example `7d`, `36h`; `0` turns it off; at most `90d`; see [release cooldown](release-cooldown.md)) | `ANTGUARD_MINIMUM_RELEASE_AGE` | none | `3d` |
| `registry_lookup` (`true` lets `antguard scan` ask the npm registry for release dates, and npm and PyPI for provenance; see [registry lookups](network.md#registry-lookups)) **cannot be set in the file** | `ANTGUARD_REGISTRY_LOOKUP` | `--registry-lookup` | `false` |
| `scope.acknowledge_unsupported` (list of `path`, `reason`, `expires`; see [antguard scan](#antguard-scan)) | none | none | empty |
| `scope.exclude` (list of `path`, `reason`, `expires`; see [antguard scan](#antguard-scan)) | none | none | empty |
| `registries.npm`, `registries.pypi`, `registries.cargo` (lists of https URLs; see [lockfile integrity](#lockfile-integrity)) | none | none | the public registries |
| `public_mirrors.npm`, `public_mirrors.pypi`, `public_mirrors.cargo` (lists of https URLs; see [public mirrors](#public-mirrors)) | none | none | empty |
| `policy.fail_severity` (`critical`, `high`, `medium`, `low`) and `policy.exceptions` (list of `rule`, `package`, `reason`, `expires`); see [policy](policy.md) | none | none | `high`, no exceptions |
| `internal_packages.npm`, `internal_packages.pypi`, `internal_packages.cargo` (lists of names; see [dependency confusion](#dependency-confusion)) | none | none | empty |

Example: with `CI=true` in the environment, `ANTGUARD_CI=false` or
`--ci=false` turns CI mode off again. In the same way `--airgapped=false`
turns off an air-gapped mode set in the file or environment.

```yaml
# .antguard.yaml
db:
  mode: airgapped
  max_age: 7d
```

`db.max_age` accepts days (`d`) and the units `h`, `m`, `s`; it must be
greater than zero and at most 366 days.

```yaml
# .antguard.yaml: packages may come from these registries only
registries:
  npm:
    - https://registry.npmjs.org
    - https://npm.example.com/repository/internal
  pypi:
    - https://pypi.example.com/simple
    - https://pypi.example.com/packages # where the files are
```

A `registries` URL must use `https` and must not contain credentials, a
query or a fragment. It allows every URL below its path. Index and file
hosts are separate entries. An unknown ecosystem or an empty list is an
error.

### Public mirrors

When your packages come from a mirror or proxy of the public registry, say so:

```yaml
# .antguard.yaml
public_mirrors:
  npm:
    - https://repo.example.com/api/npm/npm-public
  pypi:
    - https://repo.example.com/api/pypi/pypi-public # index
    - https://files.example.com/pypi-public # files, when on another host
```

Packages from these URLs are then compared with advisories and with the
[release cooldown](release-cooldown.md) like packages of the public registry.

- **Declare only pure mirrors.** A repository that combines internal and
  public packages under one URL is not a mirror: an internal package would
  be taken for the public one with the same name. A URL without a path
  declares the whole host.
- **It does not allow the registry.** List it under `registries` too, or the
  [lockfile integrity](#lockfile-integrity) rules report it.
- **Internal names.** A package declared under `internal_packages` that comes
  from a mirror is a [dependency confusion](#dependency-confusion) finding.
- **Where it applies.** The rules for URLs are those of `registries`. A
  package recorded with `http` does not count as coming from the mirror.
  An empty, overlapping or misspelled declaration is an error.
- **Only this file counts.** `.npmrc`, `pip.conf` and index options in a
  requirements file never make a registry trusted. Review changes to
  `.antguard.yaml` like code; the report lists every declared mirror.

See [ADR-0045](adr/0045-declared-public-mirrors.md).

### Ignored settings

A setting without effect causes a warning on stderr, also with `--quiet`. It
never shows the value and does not change the exit code. The JSON output of
`scan`, `explain`, `why` and `db status` lists the same in
`config_warnings[]`, with a `code` and, where they apply, `file`, `name` and
`suggestion`:

| Code | Meaning |
| --- | --- |
| `unknown_key` | The file has a key that is not listed above. |
| `dotted_key` | The file has a key such as `db.mode:` instead of `mode:` below `db:`. |
| `unknown_variable` | An `ANTGUARD_*` variable does not exist. |
| `file_only_key` | An `ANTGUARD_*` variable names a key that only the file can set. |
| `not_from_file` | The file has a key that only an `ANTGUARD_*` variable or a flag can set: `registry_lookup`. |
| `unused_file` | The scanned directory has an `.antguard.yaml` that is not the file in use. It is not read. |
| `wrong_file_name` | The directory where `antguard` runs has an `.antguard.yml`. Only `.antguard.yaml` is read. |

An unknown key under `policy` is an error (exit `3`, `POLICY_INVALID`). See
[ADR-0060](adr/0060-ignored-settings.md). An invalid file or value exits with code `2` and reason `CONFIG_INVALID`.

## Exit codes

What to do for each code is described in [exit codes](exit-codes.md). The
codes are stable and safe to use in scripts and CI:

| Code | Meaning |
| --- | --- |
| `0` | Success: the run completed and no policy failed. |
| `1` | A policy failed. |
| `2` | Usage error: invalid flag, argument, command or configuration. |
| `3` | Incomplete: scan error, unsupported coverage, missing, stale or unverified database, a failed database update, invalid policy, an interrupted run, or an internal error. |

When several conditions occur in one run, the code with the highest
priority wins: `2` > `3` > `1` > `0`. A policy failure never hides
incomplete coverage. Machine-readable reports list every condition under
`exit.reasons[]`, each with a stable `code`:

| Reason | Exit code | Meaning |
| --- | --- | --- |
| `POLICY_FAIL` | 1 | A policy rule failed. |
| `USAGE_ERROR` | 2 | Invalid flag, argument or command. |
| `CONFIG_INVALID` | 2 | Invalid configuration file or value. |
| `COVERAGE_UNSUPPORTED` | 3 | A file or ecosystem in scope is not supported and was not acknowledged. |
| `PARSE_ERROR` | 3 | A supported file failed to parse. Not accepted by `--allow-partial`. |
| `SCAN_ERROR` | 3 | The scan failed for another reason. |
| `SCOPE_EMPTY` | 3 | Paths were excluded with `scope.exclude` and no scanned file is left. Not accepted by `--allow-partial`. |
| `DB_MISSING` | 3 | No vulnerability database is available. |
| `DB_STALE` | 3 | The vulnerability database is older than allowed. |
| `DB_UNVERIFIED` | 3 | The vulnerability database could not be verified. |
| `DB_UPDATE_FAILED` | 3 | The vulnerability database could not be updated: unreachable source, HTTP error or invalid data, another update of the same database in progress, a bundle that is older than the database, or (Windows) the file is open in another process. The previous database is left unchanged. |
| `MATCH_INCOMPLETE` | 3 | For at least one package it could not be decided whether an advisory applies (for example a range given only as git commits). The subject names the advisory and the package. |
| `LOOKUP_NOT_FOUND` | 3 | The identifier given to `antguard explain` is neither in the vulnerability database nor among the findings of the project, so the question could not be answered. |
| `POLICY_INVALID` | 3 | The policy could not be loaded or is invalid. |
| `INTERRUPTED` | 3 | The run was cancelled (for example with Ctrl+C). |
| `INTERNAL_ERROR` | 3 | An unexpected internal error occurred. |

Unknown reasons are treated as `3`, so an unexpected condition never turns
into a success.

### Interrupting a run (Ctrl+C)

The first Ctrl+C (SIGINT) or SIGTERM cancels the running command, which
stops cleanly and exits with code `3` (reason `INTERRUPTED`): an interrupted
run is incomplete and never reports success. A second Ctrl+C terminates the
process immediately with the operating system's default behaviour (on
Unix shells usually status `130`).

## Vulnerability database

Scans are matched against a local SQLite database, by default
`vulndb.sqlite` in the antguard cache directory (`~/.cache/antguard` on
Linux, `~/Library/Caches/antguard` on macOS, `%LocalAppData%\antguard` on
Windows). `--db-path <file>` selects another file.

### `antguard db update`

```
antguard db update --source osv-direct --ecosystem Go --ecosystem crates.io
```

| Flag | Meaning |
| --- | --- |
| `--source osv-direct` | Read the official per-ecosystem exports of [OSV.dev](https://google.github.io/osv.dev/data/#data-dumps) directly. `--source` is required; the other values are `ghsa` and `ghsa-malware` (see [GitHub Advisory Database](#github-advisory-database)), `cisa-kev` (see [CISA KEV](#cisa-kev)) and `release-index` (see [Release index](#release-index)). A signed database distribution is planned. |
| `--ecosystem <name>` | Required with `osv-direct`, repeatable. An OSV ecosystem name as listed in [ecosystems.txt](https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt), for example `Go`, `npm`, `PyPI`, `Maven`, `crates.io`, `RubyGems`, `NuGet`, `Packagist`, `"GitHub Actions"`. Case is ignored. An unknown name is a usage error (exit `2`). |
| `--db-path <file>` | Database file to update. Created if it does not exist. |
| `--fresh` | Build a new database instead of updating a copy of the current one. Use it to replace a database that cannot be read. |
| `-o, --output text\|json` | Output format. |

What it does:

- Downloads `<ecosystem>/all.zip` for every ecosystem (see
  [network.md](network.md) for hosts, data sent and limits). An export that
  did not change since the last update (same ETag) is not downloaded again.
- Converts every record to the canonical advisory model: aliases, affected
  packages with ranges, events and versions, severity vectors per source,
  the rating that GitHub states in words,
  withdrawn records, malicious package records (`MAL-*`, or records with a
  `MAL-*` alias), references and CWEs. The original OSV record is stored
  unchanged. Nothing is invented: a missing date stays unknown, and severity
  scores stay "not available" because OSV publishes vectors, not scores.
- Skips (and counts) records that do not follow the OSV schema instead of
  storing them partially.
- Records for every advisory its source URL, fetch time and data license,
  and for every ecosystem the fetch time and the upstream modification time.
- Works on a copy of the database and replaces the file atomically only
  after the import finished and the copy passed an integrity check. A failed
  or interrupted update leaves the previous database unchanged and exits
  with code `3` (`DB_UPDATE_FAILED` or `INTERRUPTED`).
- Takes an exclusive lock on `<database>.lock` before it contacts the
  network and holds it until the new file is in place. A second
  `db update` of the same database fails at once with code `3`
  (`DB_UPDATE_FAILED`) and changes nothing; run it again when the first one
  has finished. The lock is an operating system file lock, released
  automatically if the process dies, so a crash never leaves the database
  locked. The `.lock` file itself stays next to the database on purpose.
- Readers do not take the lock. On Linux and macOS a scan or `db status`
  that has the database open keeps reading the file it opened, and the next
  run sees the new one. Windows does not allow replacing a file that another
  process has open: the update retries for about 3 seconds and then exits
  with code `3` (`DB_UPDATE_FAILED`), saying that the file is in use; the
  previous database is unchanged. Close the running scan and update again.
- Is refused in [air-gapped mode](#air-gapped-mode) (exit `2`) before any
  network request.

Data obtained this way is protected by HTTPS and the checksums the source
publishes only; it carries no signature, rollback or freeze protection, and
the output says so.

Records already in the database stay there when they disappear from a later
export (OSV marks retracted advisories as withdrawn instead of deleting
them). Use `--fresh` to rebuild the database from the current exports.

`--output json` prints one JSON object for every source. Its form depends on
the source, which the field `source` names: `osv-direct`, `ghsa` or
`ghsa-malware` (same form), `cisa-kev`, or `release-index`. The forms are
described by one [JSON Schema](../api/db-update.v1.schema.json). A failed
update prints no JSON object, only the error on stderr and the exit code.

### `antguard db build`

```
antguard db build --ecosystem npm --ecosystem PyPI --db-path ./vulndb.sqlite
```

Builds a new database from the original sources, without data from an earlier
one. It is short for `db update --source osv-direct --fresh` followed by
`db update --source cisa-kev`, with one difference: the file appears only when
all sources were imported. Use it to make a separate database, for example to
[export](#offline-bundle) it or to compare it with another one. To keep a
database current use `db update`, which downloads only what changed. It can
also add the other sources to the new database.

| Flag | Meaning |
| --- | --- |
| `--ecosystem <name>` | Required, repeatable, as for `osv-direct`. |
| `--db-path <file>` | The file to create. |
| `--replace` | Allow the file to exist. Its data is not kept. Without this flag an existing file is an error (exit `2`). |
| `-o, --output text\|json` | Output format, see the [JSON Schema](../api/db-build.v1.schema.json). |

Failures, the update lock and [air-gapped mode](#air-gapped-mode) work as for
`db update`.

### GitHub Advisory Database

```
antguard db update --source ghsa
antguard db update --source ghsa-malware
```

Reads advisories from GitHub itself, next to the copies in the OSV exports.
Neither source needs an account, and antguard never reads or sends a GitHub
token.

| Source | Content |
| --- | --- |
| `ghsa` | Every advisory GitHub reviewed, for all ecosystems including GitHub Actions, from the public repository (one archive, about 152 MiB; not downloaded again while it is unchanged). |
| `ghsa-malware` | Malicious package advisories, which the repository does not contain, from the public API: the last 14 days at first, afterwards the changes since the last update. |

Both work like `osv-direct`: on a copy of the database, under the update
lock, refused in air-gapped mode, and a failure leaves the database
unchanged and exits with `3` (`DB_UPDATE_FAILED`). `--ecosystem`, `--fresh`
and `--window` do not apply (exit `2`).

- **They complement OSV and do not replace it.** What they add is mostly
  time: a new or changed advisory is at GitHub some hours before it is in
  the OSV export. A scan still needs `osv-direct` for every ecosystem of the
  project and reports `DB_MISSING` without it.
- **One vulnerability stays one finding.** Every source keeps its own
  record, original data and provenance, and an update only touches records
  of its own source. A scan merges records with the same ID or a common
  alias; `antguard explain` lists each of them.
- An advisory counts as withdrawn only when every source that has it
  withdrew it. A finding is malicious when one of its records is.
- Once imported, `ghsa` and `ghsa-malware` have the 24 hour
  [freshness](#freshness) limit like the OSV exports: update them as often.
- An archive older than the stored one is refused. Advisories that GitHub
  no longer lists as reviewed, but did not withdraw, are kept and named in
  a warning.
- GitHub answers 60 API requests per hour and network address. When they
  run out during `ghsa-malware`, what was read is stored, a warning says up
  to when it is complete, and the source counts as current only up to then;
  run the command again after an hour. In JSON: `complete` and `reached`.
- A malware version range that antguard cannot read is treated as every
  version.

Limits: unreviewed advisories are not imported (almost none names a
package). Older malware advisories come from OSV only. The import covers all ecosystems and can add
several hundred MiB to the database. The data is protected by HTTPS only:
GitHub publishes no checksum or signature for it.

### CISA KEV

```
antguard db update --source cisa-kev
```

Downloads the [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
(the official JSON feed, about 2 MiB) and replaces the copy stored in the
database. It works like `osv-direct`: on a copy of the database, under the
update lock, refused in air-gapped mode, and a failure leaves the database
unchanged and exits with `3` (`DB_UPDATE_FAILED`). `--ecosystem` and
`--fresh` do not apply (exit `2`).

- The catalog is validated strictly against its
  [published schema](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json):
  a `count` that differs from the number of entries, a duplicate CVE ID, a
  date that is not `YYYY-MM-DD`, a `knownRansomwareCampaignUse` other than
  `Known` or `Unknown` (the field is required by antguard), a malformed CVE
  or CWE identifier, duplicate JSON keys or invalid UTF-8 reject the whole
  catalog. Nothing is filled in or guessed. Fields antguard does not know
  are allowed, as the schema allows them, and logged.
- Every entry is stored as published: CVE ID, vendor, product, name, date
  added, description, required action, due date, ransomware use, forensic
  triage (when present), notes and CWEs. Entries that left the catalog are
  removed.
- A catalog older than the stored one (by `dateReleased`) is refused, so a
  stale or replayed copy cannot replace newer data.
- An unchanged catalog (same ETag or Last-Modified) is not downloaded
  again; the fetch time is still updated.
- The source is recorded as `cisa-kev` with the 24 hour
  [freshness](#freshness) limit, and its license as `CC0-1.0`.

KEV lists vendors and products, not packages. Entries reach advisories
through CVE IDs: an entry is **mapped** when at least one advisory in the
database that is not withdrawn has the CVE as its ID or as an alias. After
every update the command prints this coverage: mapped and unmapped KEV
CVEs, the same for entries with known ransomware campaign use, and the
mapped CVEs per ecosystem (in JSON: `coverage.entries`, `mapped`,
`unmapped`, `ratio`, `ransomware_known`, `by_ecosystem`). The coverage
depends on which ecosystems you imported, so import them before or after
KEV; `db status` always shows the current value.

Most KEV entries are vendor products and network devices, not open-source
packages, so the coverage is low and a KEV flag on a dependency finding is
rare. A finding without a KEV flag is not shown to be safe, and
AntTechGuardian is not ransomware protection.

The KEV data is protected by HTTPS only: CISA publishes no checksum or
signature for the feed.

### Release index

```
antguard db update --source release-index --ecosystem Go --ecosystem PyPI --ecosystem crates.io
```

Builds the index of recently published versions that the release cooldown
reads, so that "how old is this version?" can be answered offline. It
works like the other sources: on a copy of the database, under the update
lock, refused in air-gapped mode, and a failure leaves the database
unchanged and exits with `3` (`DB_UPDATE_FAILED`).

| Flag | Meaning |
| --- | --- |
| `--ecosystem <name>` | Required, repeatable: `Go`, `PyPI` or `crates.io` (case is ignored). Other ecosystems are a usage error (exit `2`); npm offers no bulk feed of publication times. |
| `--window <age>` | How far back the index reaches, for example `14d`, for every ecosystem of the run. At most `90d`. Default: `7d` for Go, `30d` for PyPI and crates.io. |

- **Go** is read from the [module index](https://index.golang.org/), the
  public record of when the Go module mirror first served each version.
  That time is used as the publication time: it is never earlier than the
  author's own commit or tag time, so a version can only look newer, not
  older. Only tagged versions are indexed; pseudo-versions (one per commit)
  are not, and the cooldown cannot judge them. The index is large: 30 days
  are about 7,000 requests (roughly three hours) the first time, which is
  why the default is 7 days, about a quarter of that. Later updates
  continue where the last one stopped. A cooldown (`minimum_release_age`)
  longer than 7 days needs a longer `--window` on every update; without it
  the scan reports the Go versions as not checked.
- **PyPI** is read from the changelog of the PyPI XML-RPC interface
  (`changelog_since_serial`); a version's publication time is the time of
  its `new release` event. Names are normalized and versions put in
  canonical PEP 440 form, as the scanner does. The first run searches the
  starting point with about 25 small requests.
- **crates.io** is read from the daily
  [database dump](https://crates.io/data-access). Only the needed files of
  the archive are downloaded, but these are large: about 1.8 GiB for every
  new dump (roughly three minutes at 10 MB/s, 400 MB of memory), whatever
  the window. When the dump is still the stored one, an update takes a
  second. The covered period ends when the dump was made, which can be more
  than a day ago; a window that starts later than that is an error. Names
  are compared without regard to case and to `-` or `_`, as crates.io does.
  Yanked versions are included, because yanking does not unpublish a
  version, and marked, so that they are not [suggested](#upgrade-suggestions).
- No request names a package. Every response is validated and bounded; a
  feed that goes backwards in time, reports a release in the future or
  cannot advance rejects the update.
- An ecosystem whose stored index still covers the requested window
  continues from where it stopped; otherwise (first run, longer window, a
  gap) it is read again. Versions older than the window are removed, and the
  covered period starts later accordingly: an update without `--window` cuts
  a Go index of 30 days to 7.
- Two warnings on stderr are about the window. They appear before the
  download starts, so you can still stop and keep the stored index, and they
  do not change the exit code. In JSON they are in `ecosystems[].warnings`
  (empty when there are none):

  | `code` | Meaning |
  | --- | --- |
  | `window_cuts_index` | The window of the previous update was longer, and the rest of the index is removed. `previous_window_seconds` is that window. Not reported for a rebuild with `--fresh`, nor for the first update of an index that an older version of antguard wrote, because such an index does not say which window it was built with. |
  | `window_below_cooldown` | The window is shorter than `minimum_release_age` (`minimum_release_age_seconds`) of the configuration in use, so the cooldown will report older versions as not checked. |
- The sources are recorded as `release-index/go`, `release-index/pypi` and
  `release-index/crates.io`
  with the 24 hour [freshness](#freshness) limit, and their license as
  `NOASSERTION` (the registries publish no license for these feeds). A scan
  does not depend on them; only the cooldown does.

What the index can and cannot tell: a version in the index was published
at the stored time. A version that is absent was not published inside the
covered period, so it is older than the period only if the period reaches
back far enough; otherwise its age is unknown and the cooldown must say so.
A version published after the last update is unknown to the index, just as
a newer advisory is unknown to the database. For crates.io the index goes
further: it also lists every version that existed when the dump was made,
so a version published after it is reported as unknown and never mistaken
for an old one (`all_versions_listed` in the JSON output). This is why the
24 hour freshness limit can count from the last successful update for a
dump that is itself up to a day old.

The feeds are protected by HTTPS only; they are not signed.

### `antguard db status`

Prints the database path, schema version, time of the last update, number
of advisories, file size, the freshness of every source (`osv-direct/<ecosystem>`,
`ghsa`, `ghsa-malware`, `cisa-kev`, `release-index/<ecosystem>`), the stored KEV catalog (version,
release time, entries, entries with known ransomware use, mapping
coverage), the release index per ecosystem (covered period, number of
releases, scope, window of the last update) and the data license
of every source with its attribution. For every source it
shows its age, the limit that applies and whether it is stale, plus the
overall freshness and the policy in force (see [freshness](#freshness)).
`-o json` prints the same as a stable JSON object with a `freshness` object
(`state`: `fresh`, `stale` or `missing`; `mode`, `ci`, `enforced`,
`max_age_override`, `relaxed`, `evaluated_at`), per source `age_seconds`,
`max_age_seconds`, `limit_feed`, `feeds`, `stale` and `clock_skew`, a
`kev` object (`catalog`, `coverage`; absent when no catalog is stored), a
`release_index` array (per ecosystem `covered_from`, `covered_to`, `scope`
`all` or `tagged`, `releases`, and `window_seconds`, the window of the last
update, absent when it was not recorded; empty when none is stored), an
`exit` object with `code` and `reasons[]`, and an `attribution` object. The
format is described by a [JSON Schema](../api/db-status.v1.schema.json).
Without a readable database there is no JSON object, only the error on
stderr and the exit code.

Exit codes: a missing database exits with `3` (`DB_MISSING`), a damaged
one with `3` (`DB_UNVERIFIED`). A stale database exits with `3`
(`DB_STALE`) in CI and in air-gapped mode, after printing the report, so
`antguard db status --ci` can guard a pipeline before a scan; in an
interactive run it prints a warning to stderr and exits with `0`.

### Freshness

Advisories, and above all reports of malicious packages, lose their value
quickly, so the database has a maximum age. The age of a source is the time
since antguard last fetched it successfully; an export the source reports
as unchanged also counts as fetched. The time the source itself last
changed is shown but does not count: a small ecosystem export can stay
unchanged for months and still be current.

| Data a source carries | Limit |
| --- | --- |
| Advisories only | 3 days |
| Malicious package reports (`MAL-*`) or the CISA KEV catalog | 24 hours |
| Release index (judged only by the [release cooldown](#release-cooldown)) | 24 hours |
| Unknown kind of source | 24 hours |

Every OSV ecosystem export contains the malicious package reports of that
ecosystem next to its advisories, so every `osv-direct/<ecosystem>` source
has the 24 hour limit: in CI, run `antguard db update` at least daily, or
at the start of every pipeline (an unchanged export is not downloaded
again). A source whose fetch time lies more than 5 minutes in the future
counts as stale, because its age cannot be known; check the system clock.

| Run | Stale source | Missing database or no source |
| --- | --- | --- |
| Interactive | Warning, the run continues | Exit `3` (`DB_MISSING`) |
| CI (`CI=true`, `ANTGUARD_CI=true` or `--ci`) | Exit `3` (`DB_STALE`) | Exit `3` (`DB_MISSING`) |
| Air-gapped (`--airgapped`) | Exit `3` (`DB_STALE`) | Exit `3` (`DB_MISSING`) |

A missing database fails everywhere: without data a scan would look clean.

**Relaxing the limits.** `db.max_age` (or `ANTGUARD_DB_MAX_AGE`) replaces
both built-in limits with one explicit value. Nothing else relaxes them.
A relaxation is shown in the text report and recorded in the JSON report
(`max_age_override`, `relaxed: true`), so it is never silent. A value of 24
hours or less relaxes nothing, and the report says only that the limit was
set.

### Air-gapped mode

For machines without internet access, enable air-gapped mode with
`--airgapped`, `db.mode: airgapped` or `ANTGUARD_DB_MODE=airgapped`. It
requires an explicit `db.max_age` matching how often you bring in a new
database (for example `7d`); without it the configuration is invalid
(exit `2`, `CONFIG_INVALID`).

In this mode:

- No command contacts the network for the vulnerability database.
  `antguard db update` and `antguard db build` are refused with exit `2`
  before any request; there is no online check of any kind.
- The database is brought in as a file, the
  [offline bundle](#offline-bundle): export it on a connected machine and
  import it here.
- Freshness is measured against `db.max_age` from the fetch time recorded
  on the connected machine, and is enforced (exit `3`, `DB_STALE`) in every
  run, interactive or CI. The report shows the mode and the limit.

### Offline bundle

```
# connected machine
antguard db update --source osv-direct --ecosystem npm
antguard db export --offline-bundle antguard-db.tar.gz

# air-gapped machine
antguard db import antguard-db.tar.gz --sha256 <checksum printed by the export>
```

A bundle is one compressed file with the whole database. Neither command uses
the network.

> **A bundle is not signed.** Nothing in it proves who made it, or that its
> data and fetch times are genuine. The checksum inside only finds damage.
> `db export` prints the SHA-256 of the file: send it to the other machine
> over another channel, for example by phone or a ticket, and pass it to
> `--sha256`. This proves that the file is the exported one. Signed bundles
> are planned ([ADR-0002](adr/0002-tuf-and-db-distribution.md)).

**The age of the data does not change.** [Freshness](#freshness) counts from
the time each source was fetched on the connected machine, not from the
export or import. So update before you export.

`antguard db export`:

| Flag | Meaning |
| --- | --- |
| `--offline-bundle <file>` | The bundle to write. Required. An existing file is not overwritten (exit `2`). |
| `--db-path <file>` | The database to export. It is not changed. |
| `-o, --output text\|json` | Output format, see the [JSON Schema](../api/db-export.v1.schema.json). |

A stale database is exported with a warning; in CI and air-gapped mode it is
not (exit `3`, `DB_STALE`). The same database gives the same bundle, byte for
byte, with the same version of antguard.

`antguard db import <bundle>`:

| Flag | Meaning |
| --- | --- |
| `--sha256 <checksum>` | Expected SHA-256 of the file, compared before its content is read. |
| `--allow-older` | Import although the current database is ahead of the bundle (see below). |
| `--db-path <file>` | The database to create or replace. |
| `-o, --output text\|json` | Output format, see the [JSON Schema](../api/db-import.v1.schema.json). |

- The bundle is unpacked next to the database and checked before it replaces
  the database in one step: format, size, checksum, structure (exactly the
  tables antguard creates, nothing else) and integrity. A bundle that fails
  exits with `3` (`DB_UNVERIFIED`), and the database stays as it was.
- The bundle may come from an older version of antguard; its database is
  converted. If it comes from a newer version with another database layout,
  it is refused: update antguard on this machine.
- The import is refused (exit `3`, `DB_UPDATE_FAILED`) when the current
  database has newer data for any source, has a source that the bundle does
  not have, or cannot be read. `--allow-older` replaces it anyway and says
  what was lost. The bundle replaces the whole database; nothing is merged.
- Data that is too old is still imported, because it can be better than what
  was there. The command then exits with `3` (`DB_STALE`) in CI and
  air-gapped mode, like a scan.
- A source with a fetch time in the future is refused: check the clocks of
  both machines.
- Like an update, both commands need space for a second copy of the database.

Copying `vulndb.sqlite` by hand still works, but none of this is checked then.

### Data licenses

OSV.dev does not license its data as a whole; every upstream database keeps
its own license (for example the GitHub Advisory Database: CC-BY-4.0,
RustSec: CC0-1.0, OpenSSF Malicious Packages: Apache-2.0). antguard records
the license per advisory from the license a record states for itself, or
else from the source license listed on the
[OSV data page](https://google.github.io/osv.dev/data/), matched by the
identifier prefix. Sources whose license is not a single SPDX license there
are recorded as `NOASSERTION`. `antguard db status` lists every license with
the attribution to show.

Data read from the GitHub Advisory Database directly (`ghsa`,
`ghsa-malware`) is recorded as CC-BY-4.0 with the attribution "GitHub
Advisory Database" ([license](https://github.com/github/advisory-database/blob/main/LICENSE.md)).

The CISA KEV catalog is distributed by CISA under CC0 1.0
([license statement](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)).
Its use does not authorize use of the CISA logo or the DHS seal and does
not imply an endorsement by CISA or DHS.

## Language

The interface is available in English (`en`) and Indonesian (`id`). The
language is chosen in this order:

1. `--lang`
2. `ANTGUARD_LANG`
3. `lang` in the configuration file
4. the system locale: the first non-empty value of `LC_ALL`,
   `LC_MESSAGES`, `LANG` (for example `id_ID.UTF-8` selects Indonesian)
5. English

An unsupported value given explicitly (`--lang fr`) is a usage error; an
unsupported system locale silently falls back to English. On Windows, set
`--lang` or `ANTGUARD_LANG`, since the Windows display language is not read.

JSON output never changes with the language: field names and reason codes
are always the same.

## Colors and terminals

Colors are only used when the output is a terminal. They are disabled when
output is piped or redirected, when `NO_COLOR` is set, when `TERM=dumb`, with
`--no-color`, and in CI mode.

### Progress

While `antguard scan`, `explain` or `why` runs, a line on stderr says what it
is doing: how many files and directories it has seen, how many of the
manifests and lockfiles it has read, or how many packages it is comparing,
and the time since the start. There is no percentage and no estimate of the
time left. The line appears after half a second and is removed before the
report, a message or an error is printed, and when the run is interrupted.

It is only shown when stderr is a terminal of at least 20 columns. It is off
in CI mode, with `--quiet` or `log_level: error`, and when `TERM=dumb`. The
report on stdout is the same with and without it. The line never contains
names from the scanned project.

## Shell completion

```bash
# bash
source <(antguard completion bash)
# zsh
source <(antguard completion zsh)
# fish
antguard completion fish | source
# PowerShell
antguard completion powershell | Out-String | Invoke-Expression
```

Add the line to your shell profile to load completions in every session.
Completion descriptions follow the interface language.
