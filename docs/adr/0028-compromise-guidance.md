# ADR-0028: Guidance for malicious packages

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

A malicious package often runs while it is installed, so removing it does not undo the damage. After a `MAL-*` finding a team needs to know since when the version was in use, which secrets to rotate and whether there are traces in the repository. The scanned repository is untrusted, and so is the text of advisories.

Of the 238,777 records evaluated from a local OSV database, about 85 % do not name any kind of secret and about 96 % carry no hash, file or campaign that could be searched for. Guidance that hides this would look more certain than it is.

## Decision

1. **Information only.** The guidance creates no findings and no exit reasons. The package fails the scan through `block-malware` ([ADR-0026](0026-built-in-policy.md)). Errors, limits and panics in the guidance are shown in it and change nothing else. Only a cancelled run stops.
2. **Own read-only git reader** (`internal/gitrepo`), in Go, without starting a process. It reads `HEAD`, refs, loose objects and version 2 packs, and checks the hash of every object. It never reads the repository's config (since [ADR-0049](0049-worktrees-and-submodules.md) one setting, for submodules), hooks, attributes or replace refs. All access is confined to `.git` with `os.Root`; symbolic links and special files are refused. Objects (64 MiB each, 4 GiB in total), packs (200) and delta chains (4096) are limited.
3. **Date of introduction.** All ancestors of `HEAD` are examined (at most 20,000 commits and 10 seconds), and each distinct version of the lockfile is parsed with the same adapter as the scan. A commit introduced the version when it contains it and none of its parents does. The oldest such commit is reported with the date recorded in git.
4. **Unknown instead of a wrong date.** If a commit contains the version and one of its parents cannot be examined, the version may be older. The answer is then "unknown" with a reason, plus the oldest commit known to contain it. This covers shallow and partial clones, damaged objects and limits. Directories without a repository, linked worktrees and submodules (`.git` is a file; see [ADR-0049](0049-worktrees-and-submodules.md) for those that are read by now), uncommitted or untracked lockfiles, unsupported formats and implausible dates are unknown as well. In a shallow clone that does show the introduction, the date is given with a note that older history is missing.
5. **Every statement names its basis.**

   | Basis | Meaning |
   | --- | --- |
   | `advisory_data` | Structured field of the advisory record |
   | `advisory_text` | Conclusion from the advisory text by fixed rules, shown with the sentence it rests on |
   | `public_report` | Workflow name from a public report, shown with its URL, only if the advisory names that campaign |
   | `general` | General advice, not about this package |
   | `repository` | Files in the project that show an environment, such as a CI configuration |

6. **Static search.** Files in the scan target (at most 1,000,000 entries, 20 seconds, 64 MiB per file) are compared with recorded hashes, repository paths and workflow names. Common names such as `index.js` are not searched for by name. Paths outside a repository and network indicators are listed or counted as not checked. "None found" always says that it is not evidence of safety. The walk is sequential; up to 8 workers compute the hashes, and the results are put back in the order of the walk. A worker opens a directory once for up to 64 of its files, after checking that no part of its path is a symbolic link. Checking and opening every file by its whole path took about 88 % of the processor time before: a tree with 78,000 files went from 37 to 4 seconds (macOS, warm cache, busy machine).
7. **Secrets are never read for their content.** The output names kinds of secrets. Files are read only to compute hashes.

## Alternatives

- **Calling `git`.** Configuration in an untrusted repository can start programs (`core.fsmonitor`, `diff.*.textconv`, hooks, a promisor remote with an `ext::` URL). Each has a switch, but the list grows with git, and one missed switch means code execution. It would also make git a requirement.
- **go-git.** The license is compatible, but it adds about 15 modules, follows alternates out of the repository and makes it hard to bound object sizes. The part needed here is small.
- **Failing the scan for a matching trace.** A match on a name can be a coincidence, and the malicious package already fails the scan. Can be reconsidered for hash matches.
- **Showing the general list as if it applied to the package.** Rejected: it is labelled as general.

## Consequences

- We maintain a git object reader. It is fuzzed, tested against packs written by git and against hostile repositories.
- Alternates, reftable, SHA-256 repositories and version 1 pack indexes are reported as unknown. Renames of a lockfile are not followed: the date is then that of the rename, with a note that the commit added the file.
- The text rules are English patterns. They can miss a secret or name one that the advisory only mentions, which is why the sentence is shown.
- A committer can forge dates. The output says where the date comes from.
- Only the scan target is searched. When a subdirectory is scanned, workflows in the root of the repository are not seen.
