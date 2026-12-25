<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0061: Requirements files that commands name

- Status: Accepted
- Date: 2026-12-26

## Context

pip reads a requirements file of any name. ADR-0051 and ADR-0052 recognise
such files by name and content, which leaves out files with other extensions
and lists of bare names. A project whose only dependencies are in
`deps/base.lst` looked as if it had none, with exit code 0, although its
Dockerfile says `pip install -r deps/base.lst`.

A Dockerfile names files inside of the image, a workflow those on a runner.
Both can depend on variables and on files that earlier commands make.

## Decision

**Adapters name files, the scanner reads them.** `ParseResult` has a list
`Includes`. After all files were read, the scanner reads the named ones that
were not, with the adapter of their ecosystem, which must implement
`NamedParser`. They appear in the coverage like any other file. Their name and
content are not asked again whether they are requirements: a line that cannot be
read is a gap. A file that was already read by its name is not read twice.

The same limits apply as for other files: paths stay inside the scan root,
symbolic links are refused, directories that are not walked and excluded paths
are not read, and at most 1000 files are read this way (256 per Dockerfile or
workflow).

**A reader for commands, not a shell.** It knows quotes, comments, `cd`,
subshells, here-documents, `sh -c`, and variables with one plain value. It
follows no conditions or loops and never runs anything. What depends on more is
not known. It reads `install`, `download` and `wheel` of pip, also through
`python -m pip`, `uv pip` and a variable that names pip.

**Dockerfile.** `COPY`, `ADD`, bind mounts, stages and `WORKDIR` are followed
back from the name in the image to the build context. The build context is not
in the file. The directory of the Dockerfile is tried first, then those above
it. A file that no copy accounts for is never guessed from its base name.

**Workflows and composite actions.** Names start at the root of the repository.
`working-directory`, `env`, the path of `actions/checkout`,
`github.workspace` and `github.action_path` are applied. Files of a checkout of
another repository are not looked for.

**What leads to no file is an unresolved entry**, with the name as written, its
place and the reason. It is no gap and does not change the exit code: often the
file is made by an earlier command (`pip freeze > all.txt`), and ADR-0052
treats the files that tox names in the same way. A symbolic link is a gap, like
one named `requirements.txt`. URLs are never fetched, and are shown without
credentials.

## Consequences

- Packages of such files are found. The exit code of a scan can change from 0 to
  1, or to 3 when a named file cannot be read.
- On 55 public repositories no package or gap was added, and 6 unresolved
  entries: 1 file that a command makes, 2 that a user can add for a build, 1 of
  another repository, and 2 names that depend on variables.
- When a Dockerfile is built with another context than assumed, a file with the
  same path in a nearer directory is read instead. It is part of the project
  as well.

## Not covered

- Constraints named with `-c`: they install nothing, and the versions they set
  for a file named with `-r` are not applied.
- A file called like constraints below a `requirements` directory stays a
  constraints file, also when a command installs it.
- `uv pip sync`, `pip-sync`, scripts and Makefiles that a command runs, `ONBUILD`,
  Compose files and other CI systems.

## Alternatives considered

- **Let the Dockerfile adapter read the file itself.** The file would not be in
  the coverage, and its packages would look like those of the Dockerfile.
- **A gap for every name that leads to no file.** Builds that export a lockfile
  first would always fail with exit code 3, although the lockfile is scanned.
- **A library for shell syntax.** It would be more exact about syntax, but the
  open questions are about files and variables, and it adds a dependency.
