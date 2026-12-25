# Dependency confusion fixtures

Every file in this directory is synthetic. Package names and hashes are
invented, `example.invalid` never resolves, and nothing here was produced by a
package manager or taken from a real attack.

Each directory is a project whose `.antguard.yaml` declares internal packages
and a private registry. The expected results are listed in
`cmd/antguard/scan_confusion_test.go`.

| Entry | Situation |
| --- | --- |
| `public` | an internal name that the lockfile takes from the public registry |
| `private` | an internal name from the configured private registry |
| `unknown` | an internal name from a registry that is not configured |
| `git` | an internal name from a git repository |
| `any` | an internal name without an index, in a file with several |
| `pinned` | an internal name with an exact version in a manifest, from the public registry |
| `patched` | an internal name for which `[patch]` has another source |
| `outside` | not declared as internal, from the public registry |
