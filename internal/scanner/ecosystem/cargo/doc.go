// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cargo is the ecosystem adapter for Rust crates (OSV ecosystem
// "crates.io"). It parses files only: Cargo, rustc and the network are
// never used.
//
// # Formats
//
//   - Cargo.lock, every encoding Cargo has written: version 1 (no version
//     key, checksums in [metadata], optionally a [root] package), version 2
//     (no version key, checksums in the packages), version 3 and version 4.
//     Any other version is a parse error. Each package from a registry or
//     a git repository becomes a node; "checksum" is kept as
//     Package.Integrity ("sha256:<hex>") and "source" as Package.Resolved.
//     Dependency references ("name", "name version" or
//     "name version (source)") are resolved the way Cargo resolves them;
//     a reference that matches no package or more than one is a parse
//     error, so several versions of one crate always get the right edges.
//   - Cargo.toml. Next to a Cargo.lock, or inside a workspace whose root
//     has a Cargo.lock, it adds nothing: the lockfile reports the
//     packages. On its own, every declared dependency (dependencies,
//     dev-dependencies, build-dependencies, also per target) is reported
//     as a requirement. Only an exact "=x.y.z" requirement on crates.io
//     resolves to a package; every other one is unresolved (low
//     confidence) and never given an invented version.
//
// # First-party code
//
// Lockfile packages without a source are local path crates: the root
// package, workspace members and path dependencies. They are first-party
// code, not packages. The crates they depend on are the direct
// dependencies of the project. The Cargo.toml next to the lockfile, the
// workspace members it lists and the path dependencies they declare are
// read to give each direct dependency its scope: [dev-dependencies] is
// dev, an optional dependency is optional, [dependencies] and
// [build-dependencies] are production. A transitive package gets the most
// important scope among the paths that reach it. A local crate outside
// the lockfile's directory is reported as an unresolved path requirement.
//
// Dependencies inherited with "workspace = true" are looked up in the
// workspace each manifest belongs to by the rules of Cargo, which need not
// be the one of the lockfile. When its root cannot be read, the declaration
// is reported as an unresolved requirement and the scopes it could affect
// count as production.
//
// # Package URLs
//
// Crates from crates.io are pkg:cargo/<name>@<version>. Crates from
// another registry carry a repository_url qualifier and crates from git a
// vcs_url qualifier ("git+<url>@<commit>"), so they never merge with the
// crates.io release of the same name and version. Credentials are removed
// from every stored URL.
//
// Binaries built with cargo-auditable are not read yet.
package cargo
