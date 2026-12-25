<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0030: GitHub Actions references

- Status: Accepted
- Date: 2026-12-24

## Context

Workflows run third-party code with the credentials of the repository. They
name it with `uses:` and a git ref, and there is no lockfile: a tag or a
branch can point to other code tomorrow. A scan must list that code and say
how firmly each reference is pinned.

Some of it cannot be read from the file. `v4` can be a tag or a branch, and
seven hexadecimal characters can be a shortened SHA, a tag or a branch. The
comment next to a pinned SHA (`# v4.1.1`) is not checked by anyone: in the
workflows of one public project the same commit of `actions/checkout` is
commented as `v2`, `v3.0.0` and `v4.1.1`.

## Decision

**Identity.** `owner/repo/path@ref` is `pkg:github/owner/repo@ref`. There is
no registered Package URL type for actions; other tools use `github` too.
GitHub downloads the repository at the ref, whatever the path, so the path
is not part of the identity. Each use is kept as an origin of the package:
line, reference as written with its path, and version comment. The type
lowers owner and repository, which GitHub does not distinguish by case. The
name keeps the spelling of the file.

**Kind of ref.** `commit` (40 hexadecimal characters; GitHub refuses tags
and branches with such names), `possible_short_commit`, `tag` and `branch`
(only for `refs/tags/` and `refs/heads/`), `tag_or_branch` and `other`. The
scan does not guess from `v` or `main` and does not ask the network. The
kind is derived from the version (`domain.ClassifyGitRef`), so no consumer
can disagree with another.

**Unresolved.** A commit and a complete version number (`v4.1.1`) name one
revision or release. Everything else (`v4`, `main`, a branch, a possible
short SHA) is marked unresolved, like `latest` for images (ADR-0020). A
complete version tag can still be moved; the kind shows that.

**Version comments** are kept only next to a SHA, in the forms people and
update tools write, and never replace the version.

**What is read.** `jobs.*.uses`, `jobs.*.steps[].uses` with nested
`parallel` steps, and `runs.steps[].uses` of actions, following the runner's
rules: `docker://` is a container image, `./` and `$/` are the repository
itself. A local target that is not among the scanned files is reported as an
unresolved path, because a workflow can check out other code there.

**Images without `uses`.** The image of a job (`container`), of each entry of
its `services` and of a Docker action (`runs.image`) is a container image
package, read like the runner reads it: a string or a mapping with `image`,
with or without `docker://`. An empty value means no container, which is how
a matrix switches one off. `credentials` are never interpreted. An image with
an expression is an unresolved requirement (ADR-0011), with the image name
when only the tag or digest is an expression and the text as written
otherwise. Expressions are not evaluated: even a matrix with fixed values can
be changed by `include`, `exclude` and conditions, and a wrong list would
look complete. `services` can be an expression as a whole; that is one
requirement. `runs.image` without `docker://` must name a Dockerfile. It is
first-party when the scan reads that file, and an unresolved path otherwise.

**Fail closed.** Parse errors are: references GitHub rejects (no ref, an
expression, no workflow path in a job), images that are not valid
references, a container mapping without `image`, a Docker action without an
image, duplicate keys, merge keys (GitHub
supports anchors and aliases, not `<<`), a key that differs from `uses`,
`steps`, `jobs`, `runs`, `container`, `services`, `image` or `parallel` only in letter case, and a `uses` key
below a key this version does not know. The last rule is for syntax GitHub
adds later: `parallel` steps are such an addition. A file without jobs or
without `runs` runs nothing and is valid here, for example a workflow that
is commented out, or another tool's `action.yml`.

**Bounds.** 8 MiB per file, 64 levels of nesting, 16,384 visited jobs and
steps including those reached through aliases, 8 levels of `parallel`.
Aliases are followed, never expanded.

**Scope** is not set: a workflow does not say whether it tests or publishes,
and an unknown scope counts as production.

**Matching.** Actions are listed as not matched, even when the database has
advisories for them. Their advisories use version ranges without the `v` of
the tags, a SHA has no version, and `v4` can be any release of a series.
Comparing them with the rules of another ecosystem would give wrong answers,
and `explain` does not call such a package unaffected.

## Consequences

- Rules about pinning and about known compromised actions can work from the
  packages and their origins alone. Rules about triggers, permissions and
  scripts need the parsed file as well.
- Files that GitHub accepts today can fail here after GitHub adds syntax that
  holds `uses` keys. That is reported (exit code 3), not skipped.
- The images of workflows are the same packages as those of Dockerfiles, so
  one image used in both is listed once with both places. Their contents are
  not scanned.
- The actions that a used action uses are unknown: reading them needs the
  network.
- On GitHub Enterprise Server the same reference can name a repository of
  that server. The file does not say so.
