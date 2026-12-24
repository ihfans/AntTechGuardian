<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0036: Paths excluded from a scan

- Status: Accepted
- Date: 2026-12-25

## Context

A file that fails to parse always makes a scan incomplete (exit `3`), also
with `--allow-partial`, and cannot be acknowledged (ADR-0012). That is right
for a broken lockfile, but some files are broken on purpose (fixtures of a
parser) or only share a name with a manifest (`action.yml` of another tool).
The only way out was to delete them.

An exclusion is also what an attacker wants: one line that makes a real
lockfile disappear from the report.

## Decision

1. **A separate setting.** `scope.exclude` has entries with `path`, `reason`
   and `expires`. `acknowledge_unsupported` keeps its meaning. Reason, the
   meaning of dates, the limit of 90 days and "configuration file only" are
   the same.
2. **One file or one directory.** A directory ends with a slash, so that a
   reviewer sees how much an entry covers. An entry whose type does not match
   the disk does not apply (`wrong_type`): replacing an excluded file with a
   directory does not hide more than was reviewed.
3. **Too broad is an error.** `.`, `./`, `/`, `*`, `**`, `**/*` and `a/..`
   stand for the whole project and are rejected, and so is every other
   pattern, because it would also cover files added later. Duplicates and an
   entry inside another one are errors as well: a part would stay excluded
   after the outer entry expired.
4. **An exclusion narrows a scan, it does not switch it off.** When something
   was excluded and no scanned file is left, the scan exits with `3` and the
   new reason `SCOPE_EMPTY`, also with `--allow-partial`. The number of
   directories an entry may cover has no other limit: a scan cannot know
   whether `testdata/` or `services/` is the important one, so it reports
   instead of guessing.
5. **The report shows what is missing.** The directory is still listed, but
   no file is opened. Every entry has a status and the names and number of the
   manifests and lockfiles it left out; if a part could not be listed, it says
   so. The coverage is never `complete` and the closing line says that the
   scan does not cover the whole project.
6. **To other files an excluded path does not exist.** Parsers read other
   files: a sibling lockfile, workspace members, includes, local actions. They
   get a file system without the excluded paths, so nothing is read silently.
   "Missing" is the safe answer: a `package.json` whose lockfile is excluded
   reports its declared dependencies instead of relying on the lockfile, a
   local action becomes an unresolved reference, and an include fails to
   parse. The report lists the scanned files that asked for an excluded path
   (`used_by`), and a parse error names it.
7. **Exact paths on every system.** Matching is case-sensitive and does not
   normalize Unicode, as in ADR-0012, so one configuration excludes the same
   files on Linux, macOS and Windows, and a look-alike name is not covered. An
   entry that finds nothing is reported, with a hint when a path differs only
   in case or normalization. When a scanned file refers to an excluded file
   with another spelling and the file system says that it is the same file,
   it is excluded too.
8. **Symbolic links.** They are never followed. An entry can cover a link,
   not what it points to.
9. **Expired means scanned.** The path is treated as if the entry was not
   there, and the entry is listed as expired. A broken file then exits with
   `3` again.
10. **Guidance for malicious packages (ADR-0028).** Older revisions of a
    lockfile are parsed with the same paths hidden, so that they are read like
    the current one. Excluded CI and container files are no evidence of where a
    package ran. The search for traces of the malware does cover excluded
    paths, and the report says so: it only runs after a malicious package was
    found, never adds findings, and a payload in an excluded directory is
    exactly what the reader needs to know about.
11. **Report format.** `exclusions[]`, `summary.excluded` and
    `compromise.search.excluded_searched` are only written when they apply, and
    `acknowledgements[].status` can be `excluded`. The format becomes 1.2.
    Without exclusions a report has the same content as before.

## Consequences

- A project that consists only of excluded files, or whose other manifests
  are not recognized (for example only a `pyproject.toml`), cannot pass with
  an exclusion.
- A lockfile records the dependencies of all workspace members. Excluding the
  directory of a member does not remove them.
- An exclusion in a directory also covers manifests added there later. They
  appear in the report, but do not fail the scan.
- A pull request can add an exclusion to `.antguard.yaml`. Until the
  configuration is read from the base branch, that file needs a review like
  code.
- Names with `*`, `?`, `[` or a backslash cannot be excluded on their own;
  exclude the directory above them.

## Alternatives considered

- **Patterns such as `**/testdata/**`.** Rejected: short to write, but nobody
  reviews what they match next month.
- **Letting `acknowledge_unsupported` accept parse errors.** Rejected: the
  file would stay in scope with an unknown content, and the meaning of
  existing entries would change.
- **Built-in exclusion of `testdata/`.** Rejected: an attacker can use the
  name as well.
- **Failing when an exclusion hides a file that would parse.** Rejected: it
  needs reading the file, and valid fixtures with old, vulnerable versions are
  a common reason for an exclusion.
