# ADR-0025: Release index for crates.io

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

[ADR-0021](0021-release-index.md) introduced the release index that the release cooldown reads offline, for Go and PyPI, and left crates.io open. The official ways to get data from crates.io are listed in its [data access policy](https://crates.io/data-access). Facts checked on 2026-12-23:

| Source | Publication times | Finding |
| --- | --- | --- |
| Database dump, `db-dump.tar.gz` and `db-dump.zip` | `versions.csv`, column `created_at` | Made once a day (02:00 UTC). Both files are 2.7 GB with the same contents. `versions.csv` is 1.26 GB compressed (3.5 GB raw) and has no crate names; those are in `crates.csv`, 0.61 GB compressed (1.7 GB raw, mostly readmes). `metadata.json` holds the time the dump was started. |
| RSS feed `rss/updates.xml` | `pubDate` | The last 60 minutes only (976 versions, 0.5 MB). |
| Sparse index `index.crates.io` | `pubtime` per version, which ADR-0021 did not know of | One request per crate and no list of changed crates. |
| Git index on GitHub | `pubtime` as above | A clone of the whole index; needs a Git client. |
| API | `created_at` | At most 1 request per second. |

About 14,000 versions a day were published in the sampled period. The dump is up to 24 hours old when it is downloaded, and older before the next update. The freshness limit of the release index is 24 hours since the last successful update.

That age matters. In the index of ADR-0021 a version that is absent, although the window reaches back far enough, counts as *older*. A version published after the end of the coverage is absent too. For feeds read up to the present this gap is as long as the time since the update. For a daily dump it would be up to two days in which a brand new, possibly malicious version would pass as old.

## Decision

1. **Source: the daily dump, as `db-dump.zip` over HTTP range requests.** crates.io documents range requests for this purpose. Only the directory, `metadata.json`, `versions.csv` and `crates.csv` are transferred. Compared with streaming `db-dump.tar.gz` the volume is about the same (in the tar these files are followed by only 0.8 GB), but an unchanged dump is recognized after 64 KiB, a broken download continues where it stopped, the order of the files does not matter, and every file has a size and CRC-32 to check.
2. **The coverage ends when the dump was started** (`timestamp` in `metadata.json`), never at the time of the download.
3. **The index lists every version in the dump, not only recent ones.** The new table `release_listings` holds one row per crate with all of its version numbers, without times, and the coverage is marked `listed`. `releaseindex.Lookup` keeps its signature. For such an ecosystem an absent version is *older* only if it is listed. Otherwise the answer is *unknown* with the new reason `not_listed`: published after the dump, removed from crates.io, or never there. All versions (4.2 million of 420,000 crates) take about 35 MB.
4. **The freshness limit stays 24 hours for every source,** counted from the last successful update as before. For crates.io this is sound because of decision 3: the age of the dump can turn an answer into *unknown*, but never into a wrong *older*. The end of the coverage is shown by `db update` and `db status`. No limit was relaxed for any source.
5. **Updates.** The cursor is the time of the dump that was read last. If the current dump is not newer, nothing else is downloaded. A newer one is read as a whole; versions created from one hour before the previous dump are added (a version is stamped when its transaction starts and visible only when it is committed), and the listing is replaced. A dump made before the start of the requested window is an error.
6. **Names** are stored in lower case with `-` for `_`, the form in which crates.io keeps names unique, and looked up the same way. Versions are compared exactly, including build metadata.
7. **Yanked versions are included.** Yanking stops new resolutions but the version stays downloadable and keeps its publication time.
   **Which versions are yanked is stored too** (added on 2026-12-26), so that they are not suggested as an upgrade ([ADR-0057](0057-upgrade-suggestions-per-file.md)). `release_listings.yanked` names them, and `release_coverage.yanked_listed` says that they are known. An index from before has the flag unset and answers *unknown*, never *not yanked*. An update that finds the same dump does not read it again, so the answer comes with the next one, usually within a day; reading 1.7 GiB a second time for it was rejected. The state is a part of the 12 bytes that are kept per version during an update, which therefore needs no more memory. In the cooldown yanked versions count like others.
8. **Validation.** A streaming reader for the CSV that PostgreSQL writes keeps only the needed columns, found by name; a missing or repeated column is an error. Any malformed row, duplicate version, duplicate crate ID or name, version of an unknown crate, or version dated more than an hour after the start of the dump rejects the update. Limits: 16 GiB archive, 32 GiB per file, 30 million versions, 5 million crates, 256 bytes per kept value and 64 MiB per skipped value. All responses must carry the same strong ETag; if the dump is replaced during the download, reading starts over, at most twice.
9. **License.** Neither the dump nor the data access policy states a license for the data; it is recorded as `NOASSERTION`.

Measured with a 4 day window on an Apple silicon laptop: 171 s at about 10 MB/s, 1.7 GiB received, 390 MB peak memory, nothing written outside the database, 47,257 releases, a database of 63 MB. The second update against the same dump took 1.2 s.

## Consequences

- Positive: the cooldown can be decided offline for crates.io, and a version newer than the data is always reported as unknown.
- Negative: every new dump costs 1.7 GiB of download, however short the window is. That is acceptable for one build per day by a database publisher, and heavy for every developer and CI job; the planned signed database distribution removes it. Versions published after the dump are unknown for up to about two days, so projects that adopt crates within that time see *unknown* instead of a publication time.
- The listing covers crates.io only. Go and PyPI are read as feeds without a complete list of versions, so for them the gap after the last update stays as described in ADR-0021.

## Alternatives considered

- **Treat a dump older than 24 hours as stale.** Rejected: with a daily dump the index would be stale for most of the day, and *older* would still be wrong for versions published since the dump.
- **Relax the freshness limit for crates.io to 48 hours.** Rejected: it hides the gap instead of reporting it.
- **Report every absent version as unknown.** Rejected: nearly all dependencies are older than the window, so the cooldown would decide nothing.
- **Continue from the dump with the RSS feed.** It covers 60 minutes, so it only helps an updater that runs every hour and starts within an hour of a dump. Suitable for the official database pipeline, not for a command that users run now and then.
- **Ask the sparse index about the project's crates.** Rejected as in ADR-0021: it reveals the dependency list.
- **Follow the Git index.** Rejected: it needs a Git implementation and a clone of the whole index; its history is squashed from time to time.
- **Store the publication time of every version.** Rejected: several times the size without a use for the cooldown.

## Sources

- Data access policy: https://crates.io/data-access
- Database dump: https://static.crates.io/db-dump.zip (its `README.md` describes `metadata.json`)
- Index format: https://doc.rust-lang.org/cargo/reference/registry-index.html
