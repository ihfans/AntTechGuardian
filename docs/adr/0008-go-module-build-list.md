# ADR-0008: Go module build list from go.mod, go.sum and executables

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

The Go adapter must report the module versions that are built into a Go
project, without running the go command and without the network. The
inputs are `go.mod`, `go.sum` and, for executables, the build information
the Go linker embeds. Each of them describes something slightly different:

- `go.mod` lists the requirements of the main module. Since go 1.17
  (module graph pruning) it lists every module that provides a package to
  the build, at its selected version, and marks requirements that are not
  imported directly with `// indirect`. Before go 1.17 it lists only part
  of the build list. A missing go directive means go 1.16.
- `go.sum` holds the checksums of every module version and go.mod file the
  go command verified while resolving the module graph. That includes
  versions minimal version selection did not pick and modules needed only
  by tests of dependencies.
- `replace` changes the code that is built; a replacement can be another
  module version or a local directory without a version. `exclude`
  removes versions from consideration, and a requirement on an excluded
  version makes the go command pick another version through the module
  proxy. A version such as `v1.2` in go.mod is a query that the go command
  resolves over the network.

## Decision

1. `go.mod` is the build list. Requirements without `// indirect` are
   direct, the others transitive. Duplicate requirements resolve to the
   highest version, as minimal version selection does.
2. Replacements are applied: a module replaced by another module version is
   reported with the identity and version of the replacement, since that is
   the code that is built. Version-specific replacements win over
   replacements of all versions.
3. Modules replaced by a local directory are not reported. They are
   first-party code without a published version, so no advisory can match
   them by version; their own go.mod is scanned when it is inside the scan
   target, and with pruning their requirements are already listed in the
   main go.mod.
4. Anything that needs the network to resolve is a parse error, never a
   guess: a requirement on an excluded version, a non-canonical version,
   conflicting replacements, and a pre-1.17 go.mod with requirements but no
   go.sum.
5. `go.sum` is a supplementary source only. It is always validated, and a
   go.sum without a go.mod next to it is a parse error. For a go.mod at go
   1.17 or later it contributes no packages. For an older go.mod, every
   module with a content hash (not only a `/go.mod` hash) that go.mod does
   not require is reported as transitive at its highest hashed version,
   after applying replace and exclude. This over-approximates the build
   list instead of missing modules that are built.
6. Executables are read with `debug/buildinfo` from a size-limited file
   after checking the magic number, never executed. Dependencies are
   reported after replacements, with an unknown direct or transitive
   relationship, which the build information does not record. A main
   module with a canonical version is the root. The standard library is
   reported as `pkg:golang/stdlib@<version>` from the toolchain version, the
   package name the Go vulnerability database uses.
7. Package URLs use the `golang` type with the module path split at the last
   slash into namespace and name, and the module version including its `v`
   prefix.

## Consequences

- For pruned modules the reported packages match what the go command
  builds; transitive Go packages have no dependency path because go.mod
  records no module graph.
- Legacy modules can report modules that are not built (for example
  `gopkg.in/check.v1` for cobra v1.10.2). Users can run
  `go mod tidy -go=1.17` to get an exact list.
- Advisories published for a module path that was replaced by a fork under
  another path do not match the fork.
- Directory scans do not detect executables, because adapters decide by file
  name; scanning executables needs a separate entry point.
