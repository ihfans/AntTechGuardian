# ADR-0021: Release index for the release cooldown

- **Status:** Accepted
- **Date:** 2026-12-24
- **Extended by:** [ADR-0025](0025-crates-io-release-index.md) (crates.io), [ADR-0068](0068-npm-release-dates.md) (npm)

## Context

The release cooldown (`minimum_release_age`) flags dependency versions that were published only a few days ago, because malicious versions are usually caught and removed within that time. It must work offline and in CI, so it cannot ask a registry about every dependency during a scan. The database therefore carries an index of the versions published in a recent window (30 days by default, 7 for Go) per ecosystem.

The registries offer very different bulk feeds. Facts checked on 2026-12-23:

- **Go.** The module index `https://index.golang.org/index?since=<RFC 3339>&limit=<n>` returns JSON lines `{"Path","Version","Timestamp"}` in timestamp order, at most 2,000 per request, where the timestamp is when the module mirror first served that version. A sample of 2,000 entries covered 12 minutes; six hours held 12,787 tagged versions and many more pseudo-versions. Reading six hours took 48 seconds (about 1.6 s per page). The `.info` time of a version is the commit or tag time chosen by its author; it was months or years earlier than the index time for some sampled versions.
- **PyPI.** The XML-RPC method `changelog_since_serial(serial)` returns events `[name, version, timestamp, action, serial]` with strictly increasing serials, about 50,000 per response (14 MB). `changelog` (by time) is refused as deprecated. A version's `new release` event matched the first file upload time of the JSON API in every sampled case. Two days held about 32,000 new releases.
- **npm.** `replicate.npmjs.com/_changes` lists changed package names and sequence numbers without publication times; the time per version is only in each package document. There is no bulk feed of publication times.
- **crates.io.** The sparse index has no times; the daily database dump (`static.crates.io/db-dump.tar.gz`) has them in `versions.csv` but is large.

## Decision

1. **Storage.** A migration adds `release_versions` (ecosystem, name, version, published time; one row per version, keeping the earliest time ever seen) and `release_coverage` (per ecosystem: source, covered window `[from, to]`, provider cursor, scope). Coverage and rows change together in one transaction, so the window always describes what is stored.
2. **Meaning of absence.** A version in the index is recent with a known time. A version that is absent was not published inside the covered window; it is *older* only if the window reaches back to the instant the cooldown asks about, and of *unknown* age otherwise. `internal/releaseindex.Lookup` returns `published`, `older` or `unknown` (with the reason `no_index`, `out_of_scope` or `window_too_short`) and never guesses. The window ends at the last update: a version published after it is unknown to the index exactly as a newer advisory is unknown to the database, and the freshness limit bounds that gap.
3. **Sources.** `internal/intelligence/releases` reads Go from the module index and PyPI from `changelog_since_serial`. For PyPI the start serial for a point in time is found by a binary search (about 25 small requests that stop after the first event); names are normalized (PEP 503) and versions put in canonical PEP 440 form, the same keys the scanner uses. For Go, the index time is used as the publication time: it is when the version became available to everyone, never earlier than the author's own timestamp, so it can only make a version look newer, not older.
4. **Go pseudo-versions are out of scope.** There is one per commit; storing them would multiply the index several times over. The coverage records the scope `tagged`, and a lookup of a pseudo-version answers `unknown` (`out_of_scope`) instead of `older`.
5. **Incremental updates.** An ecosystem whose stored window reaches back far enough and ends inside the requested window continues from its cursor; otherwise (first run, longer window, gap, different source or scope) it is read again from the start of the window. Rows that fall out of the window are pruned on every update.
6. **Validation.** Feeds are parsed strictly and bounded (Go: 64 KiB per line, 16 MiB per response; PyPI: streaming XML decoder, 4 KiB per value, 256 MiB and 1,000,000 events per response, typed fields, faults rejected). Timestamps that go backwards, serials that do not grow, a page that cannot advance, or a publication time more than 10 minutes in the future reject the update. A response that ends early is retried from the same cursor.
7. **Shared HTTP client.** The new package `internal/intelligence/inet` holds the network rules (HTTPS only except loopback, TLS 1.2+, HTTPS-only redirects, bounded waits, no transparent decompression, retries with backoff and `Retry-After`). Every provider uses it. The OSV and KEV providers, which first had their own copies of these rules, read their documents through `Client.Do`, where the request and the body share one set of attempts, a 304 is accepted only as the answer to a request that carried a validator, and each attempt keeps its overall time limit (30 minutes for an OSV export, 5 minutes for the KEV catalog).
8. **Freshness.** Sources are named `release-index/<ecosystem>` and form the feed `releases` with the 24 hour limit. A scan does not depend on them: the cooldown that reads them judges their freshness itself, so a stale release index never fails a scan that does not use it. `db status` shows them.
9. **CLI.** `antguard db update --source release-index --ecosystem Go|PyPI [--window <age>]` (window at most 90 days) shares the update lock, the copy-then-rename update and the air-gapped refusal with the other sources.
10. **Default window per ecosystem** (changed on 2026-12-25). Without `--window` the Go index reaches back 7 days and the others 30, because every client builds the Go index itself and 30 days take hours. The default goes back to 30 days once a signed database is distributed. A window that is given holds for every ecosystem of the run. 7 days cover the default cooldown of 3 days; for a longer cooldown the lookup answers `unknown` (`window_too_short`), never `older`. An index built over a longer window and then updated without `--window` is cut to 7 days, rows and recorded coverage together. Keeping the longer window was rejected: how far the index reaches would then depend on the history of the database file.
11. **Warnings about the window** (added on 2026-12-25). An update warns when its window cuts the stored index and when it is shorter than `minimum_release_age`. Both are known before the first request and are shown then, because a long Go index takes hours to build again. They are warnings and not errors: the cooldown already reports what it cannot judge.
12. **The window is stored** (added on 2026-12-26). `release_coverage.window_seconds` is the window of the last completed update, and an update cuts the index when its own window is shorter, however small the difference. Before, the window was measured from the start of the covered period to the end of the update that wrote it. That included the running time of the update, hours for Go, so differences of less than 12 hours were not reported. The column is written with the last page only: a failed or interrupted update leaves the previous database, and with it the previous window. An index from before the column has no window. Its measured length could only be too long, never too short, so it proves nothing: `db status` shows the window as not recorded, and the first update after that does not say whether it cuts the index.

## Consequences

- Positive: the cooldown can be decided offline for Go (tagged versions) and PyPI, with an explicit "unknown" instead of a silent pass when the index cannot tell.
- Negative: npm and crates.io are not covered yet; the cooldown must report them as unknown. The first Go build of a 30 day window reads about 7,000 pages (roughly three hours at the measured rate); the default of 7 days needs about a quarter of that, and the planned signed database distribution avoids it. The PyPI method is a deprecated XML-RPC interface that PyPI may remove. Integrity rests on HTTPS only; the feeds carry no signature. A Go version first fetched recently but tagged long ago looks new to the cooldown.

## Alternatives considered

- **Ask the registry per dependency during the scan.** Rejected: scans must not call the network per dependency, and it leaks the dependency list.
- **Use the Go `.info` time.** Rejected: it is set by the author and can be backdated.
- **Use PyPI file upload events instead of `new release`.** Rejected: adding a file to an old release would make the release look new.
- **Index Go pseudo-versions too.** Rejected for size; revisit if the signed distribution makes size cheap.
- **npm through `_changes` plus one package document per changed package.** Deferred: hundreds of thousands of requests per month; better done once by the official pipeline than by every client.

## Sources

- Go module index: https://index.golang.org/ (documented at https://proxy.golang.org/)
- PyPI XML-RPC changelog: endpoint https://pypi.org/pypi, documented at https://docs.pypi.org/api/xml-rpc/
- npm replication: https://github.com/npm/registry-follower-tutorial
- crates.io database dump: https://static.crates.io/db-dump.tar.gz
