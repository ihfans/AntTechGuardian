# ADR-0031: GitHub Advisory Database as a second advisory source

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

antguard gets GitHub's advisories through the OSV exports ([ADR-0007](0007-osv-direct-ingest.md)). They arrive there with a delay, only for the ecosystems the user imports, and without a second, independent copy. GitHub publishes them itself in two places. All figures below were measured on 2026-12-24 without an account.

| | Repository `github/advisory-database` | REST API `api.github.com/advisories` |
| --- | --- | --- |
| Reviewed advisories | 38,877 (1,371 withdrawn), OSV format, all ecosystems | Same, own format |
| Unreviewed advisories | 393,083, of which 3 name a package | Available on request |
| GitHub Actions | 66 advisories | Available |
| Malicious packages (type `malware`) | **Not included** | Available |
| Cost of everything | One archive, 152 MiB, 24 s | 100 records per request, 60 requests per hour and address: over 6 hours for the reviewed ones alone |
| Change detection | ETag, a conditional request answers 304 | Filter by change time, sortable |
| Integrity | HTTPS; no checksum or signature. The archive names its commit | HTTPS only |

What the data adds to the OSV exports of npm, PyPI, Go and crates.io:

- Both held 22,332 GitHub records. Ten were only at GitHub, all changed after the export was made; ten were only in OSV, because GitHub no longer lists them as reviewed. No record was withdrawn in one and not in the other.
- The affected versions are the same apart from notation. OSV adds aliases to 12,648 records and lists of versions.
- Of 887 malware advisories changed within 14 days, 867 share an identifier with an OSV record, 15 name an ecosystem that was not imported, 4 are withdrawn and 1 was only at GitHub.

So the gain is freshness (hours), an independent origin, and coverage of ecosystems that were not imported from OSV. It is not a replacement: OSV also has records that GitHub does not.

## Decision

1. **Two sources.** `--source ghsa` imports the reviewed advisories from the repository archive. `--source ghsa-malware` reads malware advisories from the REST API. They have separate freshness entries, because each can fail alone.
2. **No token.** None is needed, and antguard never looks for one, neither in the environment nor in the configuration of `gh`. The malware source is limited to what the anonymous quota allows: the last 14 days at first, afterwards the changes since the last update, oldest first, in at most 50 requests.
3. **One record per source.** Several sources can publish the same advisory ID. Each keeps its own record, original data and provenance, and an update only replaces records of its own source. The key of an OSV record stays the advisory ID; other sources use `<ID>/<source>`.
4. **One finding.** Records are merged when they are matched, not when they are stored: same ID or linked by an alias ([ADR-0013](0013-vulnerability-matching.md)). A package is affected when any record says so. An advisory counts as withdrawn only when every source that has it withdrew it.
5. **Malware is not lost.** A malware advisory that GitHub took from the OpenSSF database links to its `MAL-` record; that identifier becomes an alias. The type `malware` is stored as well, so a record without a `MAL-` alias still makes the finding malicious.
6. **GitHub data never replaces OSV data.** A scan needs a current `osv-direct` export for every ecosystem of the project, with or without GitHub data. Once imported, both GitHub sources are judged by the 24 hour limit.
7. **Doubt goes to the strict side.** A malware version range that cannot be understood covers every version. A malware update that the quota cuts short keeps what it read, and the source counts as current only up to there. An archive older than the stored one, with an unknown layout, an unsafe path, or damaged, is refused as a whole.
8. **Vanished records stay.** An advisory that left the reviewed set without being withdrawn is kept and reported.

## Consequences

- All reviewed advisories of all ecosystems are stored. On a database with every npm, PyPI, Go and crates.io record that took 2 min 42 s and grew the file to 1.6 GiB.
- Scans of 74 fixture projects before and after the import had the same exit codes and undetermined advisories, and one more finding (1,015 to 1,016): an advisory GitHub had changed 14 hours after the OSV export was made.
- A user who imports the GitHub sources once must keep them current, or scans in CI fail as stale.
- Not all malware advisories of GitHub are available, only those since the first update minus 14 days. The history comes from OSV.
- A commit time older than the stored one is refused. That stops accidents and simple replays, not someone who controls the source; there is no signature to check.
- GitHub Actions advisories are stored under the ecosystem `GitHub Actions` with the name `owner/repo`, in the spelling of the source. There is no version comparison for this ecosystem yet, so they cannot decide a match.

## Alternatives considered

- **Only the REST API.** The quota makes a complete import take hours, and an interrupted one would be incomplete for reviewed advisories.
- **Clone the repository.** About 3.6 GB of history and a dependency on git, for the same content.
- **Require a token.** It would raise the quota, but needs an account, which contradicts the local-first principle. An explicit, optional token can be added later.
- **Merge records when storing them.** One row per advisory would lose the original data of one source, and the last update would win silently.
- **Import unreviewed advisories.** Practically none names a package, so they could not match anything.
