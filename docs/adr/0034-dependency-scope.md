# ADR-0034: Scope of a package in the dependency graph

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

A package can be needed in production, only for development, only as an optional dependency or only as a peer dependency. Lockfiles record this differently: npm flags every package, others only record which group of a project or package declares a dependency, and Cargo.lock records nothing for transitive dependencies. A package often has several paths to it with different scopes, and a project can have several lockfiles. The report needs one scope per package that means the same for every ecosystem and does not make a package look less important than it is.

## Decision

1. **Order.** `prod` is more important than `optional`, `optional` more than `peer`, `peer` more than `dev`. Optional dependencies are above peers because package managers install them by default and the code runs when it is there.
2. **Unknown counts as `prod`.** Missing information never lowers a package. A package reached only over paths without any lower scope is reported as `prod`, also when nothing states it.
3. **A path is as important as its weakest link.** The scope of a path is the least important scope along it, counting the scope of the direct dependency it starts with and the scope of every edge.
4. **A package is as important as its best path.** Its scope is the most important one over all paths from all direct dependencies. A package used by a development tool and by production code is `prod`.
5. **Merging comes first.** The graphs of all files are merged before scopes are computed. The same package in two files is one node, and for packages and edges found several times the more important scope is kept. A direct dependency starts with the scope of its merged node: when a file declares it as `dev` but another record of the same package is `prod` or has no scope, it starts as `prod`.
6. **The computed scope replaces the declared one** for every package that can be reached from a direct dependency. Adapters must therefore record a lower scope on the edge (`AddScopedEdge`), not only on the package. Packages that cannot be reached keep the scope their file gives.

`internal/scanner/graph` implements the rules. The result does not depend on the order of the files, and cycles are allowed.

## Consequences

- The scope is shown in the reports of `scan`, `explain` and `why`, and in graph exports. The guidance for malicious packages leaves deployed systems out of the affected environments only for `dev`. No rule of the built-in policy reads the scope: a finding in a `dev` package is judged like any other.
- The scope errs towards `prod`. An npm lockfile without the `dev` flags reports development dependencies as `prod`, although `package.json` declares them as such.
- In a repository with several projects, a package that is `dev` in one and `prod` in another is `prod` in the report of the whole repository.
- The scope of a package says nothing about which path gives it. `antguard why` shows the paths.

## Alternatives considered

- **Use the scope each lockfile declares.** Only some formats have one, and it holds for one file, not for the merged project.
- **The least important scope over all paths.** It would hide production use behind a development tool that needs the same package.
- **The scope of the shortest path.** Easy to explain, but a longer production path would be ignored.
- **Unknown as a scope of its own in the order.** Every reader would have to decide what it means. For a security report the safe reading is `prod`.
- **Peer above optional.** Possible, since a peer is often present in production too. It is then usually also a direct dependency or a dependency of another package, and that path decides.
