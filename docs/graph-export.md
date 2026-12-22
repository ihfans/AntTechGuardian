# Dependency graph model and export formats

AntTechGuardian builds one dependency graph per scan from every manifest and
lockfile it understands. This document describes how that graph is built and
classified, and the JSON, DOT (Graphviz) and GraphML formats it can be
exported to.

> **Status:** the graph builder and the exporters are implemented as
> libraries. The command-line flags that write these files are not available
> yet; this document describes the formats they will produce.

## Graph model

A node is one concrete package version, identified by its canonical
[Package URL](https://github.com/package-url/purl-spec) (for example
`pkg:npm/lodash@4.17.21`). An edge from A to B means A depends on B. The
roots of the graph are the direct dependencies of the scanned project.

### Merging several files

Each manifest or lockfile produces a partial graph. They are merged as
follows:

- The same package found in several files is one node. Its locations are
  combined, a direct relationship wins over a transitive one, and the more
  important scope wins (see the order below).
- Edges are combined. If the same edge is declared with different scopes,
  the more important scope is kept.
- The roots are the union of the roots of every file.

The result does not depend on the order in which files are read.

### Direct, transitive and depth

- Roots are **direct** dependencies with depth `1`.
- Every other package reachable from a root is **transitive**. Its depth is
  the length of the shortest path from a root: a dependency of a direct
  dependency has depth `2`, and so on.
- Cycles are allowed and never cause a package to be counted twice.
- A package that is not reachable from any root keeps the relationship its
  file declared and has depth `0`.

### Scope: prod, optional, peer, dev

Scopes are ordered by importance:

`prod` > `optional` > `peer` > `dev`

An unknown scope counts as `prod`, so missing information never makes a
package look less important than it may be.

The scope of one path from the project to a package is the **least**
important scope along it, counting the scope with which the project declares
the root and the scope of every edge. The scope of a package is the **most**
important scope over all of its paths. In practice:

- A package reachable only through dev dependencies is `dev`.
- A package reachable through at least one production path is `prod`, even
  if it is also used by dev tooling.
- A package needed only through an optional dependency (and its own
  dependencies) is `optional`; the same for `peer`.
- Packages that are not reachable from any root keep the scope their file
  declared.

## JSON

The JSON export is a single object. Its shape is stable: fields are only
added, never removed or changed in meaning, without increasing
`schema_version`.

```json
{
  "schema_version": 1,
  "roots": ["pkg:npm/app@1.0.0"],
  "nodes": [
    {
      "id": "pkg:npm/app@1.0.0",
      "name": "app",
      "version": "1.0.0",
      "ecosystem": "npm",
      "scope": "prod",
      "relationship": "direct",
      "depth": 1,
      "locations": [{ "path": "package-lock.json" }],
      "license": "MIT"
    }
  ],
  "edges": [
    { "from": "pkg:npm/app@1.0.0", "to": "pkg:npm/lib@2.0.0", "scope": "dev" }
  ]
}
```

| Field | Description |
| --- | --- |
| `schema_version` | Version of this format, currently `1`. |
| `roots` | Ids of the direct dependencies, sorted. Always an array. |
| `nodes[].id` | Canonical Package URL, unique in the document. Edges refer to it. |
| `nodes[].name`, `version` | Ecosystem-native package name and installed version. |
| `nodes[].ecosystem` | OSV ecosystem name, for example `npm`, `PyPI`, `Go`. |
| `nodes[].scope` | `prod`, `optional`, `peer`, `dev` or `unknown`. |
| `nodes[].relationship` | `direct`, `transitive` or `unknown`. |
| `nodes[].depth` | `1` for direct dependencies, `2` for their dependencies, and so on; `0` if not reachable from a root. |
| `nodes[].locations` | Files the package was found in, sorted by path. `line` is present only when known. |
| `nodes[].license` | Declared SPDX license expression; omitted when unknown. |
| `edges[].from`, `to` | Node ids: `from` depends on `to`. |
| `edges[].scope` | Declared scope of the relation: `prod`, `optional`, `peer`, `dev` or `unknown`. |

Nodes are sorted by `id` and edges by `from`, then `to`, so the same input
always produces byte-identical output.

## DOT (Graphviz)

The DOT export is a `digraph` that can be rendered with Graphviz, for
example `dot -Tsvg graph.dot -o graph.svg`. Node ids are Package URLs. Each
node carries the attributes `label` (`name@version`), `ecosystem`, `scope`,
`relationship` and `depth`; each edge carries `scope`. Direct dependencies
are drawn bold, dev packages and edges dashed, optional and peer ones dotted.

Every id and value is written as a double-quoted string. Quotes and
backslashes are escaped, line breaks become `\n`, and other control
characters or invalid UTF-8 are replaced with U+FFFD, so a package name can
never break out of its string.

## GraphML

The GraphML export follows the
[GraphML 1.0 schema](http://graphml.graphdrawing.org/) and opens in tools such
as Gephi, yEd and Cytoscape. Nodes have the ids `n0`, `n1`, ... in Package
URL order; the Package URL itself is the `purl` attribute. Declared
attributes:

| Key | For | Type | Description |
| --- | --- | --- | --- |
| `purl` | node | string | Canonical Package URL. |
| `name`, `version`, `ecosystem` | node | string | As in the JSON export. |
| `scope`, `relationship` | node | string | As in the JSON export. |
| `depth` | node | int | As in the JSON export. |
| `locations` | node | string | JSON array of file paths, for example `["package-lock.json"]`. |
| `license` | node | string | Present only when known. |
| `edge_scope` | edge | string | Declared scope of the relation (attribute name `scope`). |

All text is XML-escaped; characters that XML 1.0 does not allow are replaced
with U+FFFD.
