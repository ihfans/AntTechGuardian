// SPDX-License-Identifier: AGPL-3.0-or-later

// Package golang is the ecosystem adapter for Go modules. It reads go.mod
// and go.sum files of a scanned directory, and the build information that
// the Go linker embeds in executables. It never runs the go command and
// never uses the network.
//
// # go.mod
//
// The go.mod file of the main module is the build list of the project:
//
//   - Every require directive is one package. A requirement without an
//     "// indirect" comment is a direct dependency, one with the comment is
//     transitive. go.mod declares no edges between modules, so transitive
//     packages have no dependency path.
//   - Since Go 1.17 (module graph pruning), go.mod lists every module that
//     provides a package to the build of the main module, at its selected
//     version. For such files go.mod alone is complete.
//   - For files that declare an older go version, or none (which the go
//     command treats as go 1.16), go.mod omits modules that are only
//     needed by dependencies. These are taken from go.sum, see below. A
//     legacy go.mod with requirements but without a go.sum next to it is
//     an error, because its build list cannot be determined.
//   - A replace directive changes the module that is built: a required
//     module that is replaced by another module version is reported with
//     the identity and version of the replacement, because that is the
//     code that ends up in the build. A version-specific replacement wins
//     over one for all versions, as in the go command.
//   - A module replaced by a local directory is first-party code without a
//     published version, so it is not reported as a package. Its own
//     go.mod is scanned when it lies inside the scan target, and with
//     module graph pruning the requirements it needs are listed in the
//     main module's go.mod anyway.
//   - A requirement on a version that an exclude directive excludes is an
//     error: the go command would pick a different version, which cannot
//     be known without the module proxy. Excludes of versions that are not
//     required have no effect on the build list.
//   - retract, godebug, tool, ignore and toolchain directives do not change
//     the build list and are validated but otherwise ignored. The go and
//     toolchain directives only state minimum versions, so the Go standard
//     library is not reported from go.mod.
//   - Several requirements of the same module path are resolved the way
//     minimal version selection does: the highest version wins.
//
// # go.sum
//
// go.sum is a checksum file, not a dependency list: it holds the hashes of
// every module version and go.mod file the go command verified while
// resolving the module graph, including versions that minimal version
// selection did not pick and modules that are only needed for the tests of
// dependencies. Treating every go.sum line as a dependency would report
// modules that are not built, so go.sum is used only as a supplementary
// source:
//
//   - The file is always validated, and a malformed go.sum is an error.
//   - A go.sum without a go.mod in the same directory is an error.
//   - When the go.mod next to it declares go 1.17 or later, go.sum
//     contributes no packages.
//   - When the go.mod declares an older go version, every module that has
//     a module content hash (a line without the "/go.mod" suffix) and that
//     go.mod does not require is reported as a transitive dependency, at
//     the highest hashed version, with the replace and exclude directives
//     of go.mod applied. Lines that only hash a go.mod file never become
//     packages. This over-approximates the build list (it can include
//     modules needed only by tests of dependencies) rather than missing
//     modules that are built.
//
// # Executables
//
// [ParseBinary] reads the module information that the Go linker embeds in
// executables (ELF, Mach-O, PE, XCOFF and Plan 9 a.out), using
// [debug/buildinfo]. Files are recognized by their magic bytes and are
// never executed. Dependencies are reported with the version that was
// built, after replacements; a versioned main module is reported as the
// root of the graph, and the Go standard library is reported as the
// package "stdlib" with the toolchain version. Directory scans do not
// look at executables: [Adapter.Handles] decides by file name only.
//
// # Package URLs
//
// Packages use the purl type "golang". The namespace is the module path
// up to its last slash and the name is the last path element, so
// "github.com/spf13/cobra" is pkg:golang/github.com/spf13/cobra and
// "github.com/cpuguy83/go-md2man/v2" is
// pkg:golang/github.com/cpuguy83/go-md2man/v2. The version keeps the "v"
// prefix of the module version. Package names keep the exact module path.
package golang
