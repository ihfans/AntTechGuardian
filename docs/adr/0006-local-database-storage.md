# ADR-0006: Local vulnerability database storage

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

`antguard` matches packages against a local vulnerability database (see ADR-0002 for how the database is distributed). The local store must:

- be pure Go so that every release target builds with `CGO_ENABLED=0`;
- answer "which advisories affect package P in ecosystem E" with an index, without network calls;
- apply updates transactionally, so an interrupted import never leaves a half-written database;
- support schema migrations, an integrity check, and safe concurrent use (several readers while one writer updates, also across processes such as parallel CI jobs sharing a cache);
- keep every advisory field of the canonical model, including provenance, data license, withdrawn records and severity entries from several sources, without inventing values that are missing;
- be rebuildable: it is a cache under the user cache directory.

### Evaluation (performed 2026-12-22)

| Candidate | Version / license | Notes |
| --- | --- | --- |
| `modernc.org/sqlite` | v1.64.0, BSD-3-Clause, `go 1.26.0` | SQLite translated to Go, no CGO. Links `modernc.org/libc`, `mathutil`, `memory` (BSD-3-Clause), `remyoudompheng/bigfft` (BSD-3-Clause), `google/uuid` (BSD-3-Clause), `dustin/go-humanize`, `mattn/go-isatty`, `ncruces/go-strftime` (MIT) and `golang.org/x/sys` (BSD-3-Clause). Builds for linux, darwin and windows on amd64 and arm64. Adds about 4.3 MB to the stripped `antguard` binary (5.99 MB to 10.28 MB, darwin/arm64). |
| `github.com/mattn/go-sqlite3` | MIT | Requires CGO. Rejected. |
| `github.com/ncruces/go-sqlite3` | v0.39.0, MIT | Pure Go as well, built on SQLite compiled to WebAssembly (`go-sqlite3-wasm`). Younger and less widely used than `modernc.org/sqlite`, and the `goose` SQLite dialect is tested against `modernc.org/sqlite`. Not chosen. |
| `github.com/pressly/goose/v3` | v3.30.2, MIT, `go 1.26.0` | Migrations from an `fs.FS`, so they are embedded with `go:embed`. Its module declares many database drivers, but the core package used here links only `mfridman/interpolate` (MIT), `go.uber.org/multierr` (MIT) and `golang.org/x/sync` (BSD-3-Clause). |
| `golang-migrate/migrate` | MIT | Comparable; needs a separate SQLite driver package that wraps a specific SQLite library. Not chosen. |
| `sqlc` (`github.com/sqlc-dev/sqlc`) | v1.31.1, MIT | Generates type-safe Go code from SQL queries and the migration files. Used as a build tool only (`go run ...@v1.31.1` from a `go:generate` directive), so it is not a module dependency and is not linked into `antguard`. Runs with `CGO_ENABLED=0` for the SQLite engine. |

## Decision

1. Store the local database in one SQLite file, `vulndb.sqlite`, in the `antguard` directory under `os.UserCacheDir()` (overridable by the caller). Package `internal/storage`.
2. Use `modernc.org/sqlite`. Connections use WAL mode, `foreign_keys=ON`, a busy timeout (15 s by default) and `synchronous=NORMAL` (safe against corruption in WAL mode; the file is a rebuildable cache).
3. Concurrency: a reader pool of query-only connections and a single writer connection whose transactions start with `BEGIN IMMEDIATE`. Each read operation runs in one read transaction and therefore sees one consistent snapshot. Other processes on the same file are coordinated by SQLite file locking and the busy timeout.
4. Schema migrations with `goose` from embedded SQL files named `YYYYMMDDHHMM_<name>.sql`; the timestamp is the version. Timestamp versions keep migrations written on parallel branches from colliding. A writable open applies pending migrations; a read-only open requires the exact schema version of the running binary. A database with a newer schema than the binary supports is rejected in both modes.
5. Queries are written in SQL and compiled to Go with `sqlc`. The generated code is committed; `make generate` regenerates it with the pinned sqlc version.
6. Schema shape: one row per advisory plus child tables for aliases, CWEs, references, affected packages, affected versions, ranges, range events, severities and provenance. Child rows are keyed by the advisory ID and the position of the element in the source record, which preserves source order and lets an advisory be replaced atomically by deleting it (children cascade) and inserting it again. Affected packages are indexed by `(ecosystem, name)`, aliases by alias. Times are RFC 3339 text in UTC; unknown times and unavailable scores are `NULL`, never `0`. The original source record may be stored unchanged in a `raw` column. Database metadata (build time), per-source freshness and per-source data licenses have their own tables.
7. Withdrawn advisories are stored with their withdrawal time and returned by lookups; deciding how to report them is the matcher's job.
8. Fail closed: a missing file is reported with the `DB_MISSING` reason. SQLite corruption errors (`SQLITE_CORRUPT`, `SQLITE_NOTADB`), a failed `PRAGMA integrity_check` or foreign key check, and a schema version mismatch are reported with the `DB_UNVERIFIED` reason. Both map to exit code 3. The full integrity check reads the whole file, so it runs after the database changed on disk, not before every scan.

## Consequences

- Positive: no CGO, a single file that is easy to replace atomically, fast indexed lookups, readers never blocked by an update, and SQL that is checked at generation time.
- Negative: the binary grows by about 4.3 MB. `modernc.org/sqlite` and `modernc.org/libc` are large generated code bases; upgrades must be tested on all release targets.
- Package names are compared exactly as stored. Ecosystem specific normalization (for example PyPI name normalization) must happen before storing and before looking up, in one shared place.
- Loading an advisory issues one query per child table. This is fast for a local file but can be optimized later with batched queries if profiling shows a need.
- Two processes that open a brand new database file at the same moment both try to run the initial migration; one waits on the lock and may fail with a busy error. The database update command should create the file under a lock or by atomic rename.

## Alternatives considered

- See the evaluation table above.
- **A custom binary format or a key-value store (bbolt, Pebble):** smaller, but loses ad-hoc queries, schema migrations and the integrity tooling of SQLite. Rejected.

## Sources

- modernc.org/sqlite v1.64.0 module source (LICENSE, go.mod, `conn.go` and `sqlite.go` DSN handling) from the Go module proxy (accessed 2026-12-22)
- pressly/goose v3.30.2 module source (LICENSE, go.mod, `provider.go`, `internal/dialects/sqlite3.go`) from the Go module proxy (accessed 2026-12-22)
- sqlc v1.31.1 module source (LICENSE, go.mod) and documentation: https://docs.sqlc.dev/ (accessed 2026-12-22)
- SQLite documentation on WAL mode and `PRAGMA integrity_check`: https://www.sqlite.org/wal.html, https://www.sqlite.org/pragma.html (accessed 2026-12-22)
- Local measurements with Go 1.27.5 (`go build`, `go list -deps`, `go-licenses` v2.0.1), performed 2026-12-22
