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

## Synchronizing, constraints and triggers (added 2027-01-02)

**`uv pip sync` and `pip-sync`** install the files that they name without an
option. Which of their options have a value of their own is a fixed list, so the
value of an option that is not in it is taken for a file, and listed when there
is none. pip-sync takes `requirements.txt` when no file is named. An unresolved
entry starts with the command: `pip-sync dev.lst (not among the scanned files)`.

**Constraints** of a command are `-c` and `--constraint`, for uv also
`--constraints`. For [pip](https://pip.pypa.io/en/stable/user_guide/#constraints-files)
and [uv](https://docs.astral.sh/uv/reference/cli/#uv-pip-sync) they control which
version is installed, and not whether something is. This is what follows:

- The file is read and in the coverage, but reports no packages. If it cannot be
  read, that is a gap, since the command fails as well. It does not hide the
  packages of the files that are installed.
- It gives a version to the requirements without one in the files that the same
  command names with `-r`, by the same rules as `-c` inside of a requirements
  file (ADR-0051). This also holds for a file with a usual name, which is then
  read again. Index options in it count for these files.
- Different commands can install one file with different constraints. Each
  version is reported. If one of the commands leaves the version open, the
  requirement is an unresolved entry as well.
- A constraints file that is not found gives no entry of its own. Nothing is
  missing but versions, and the requirements without one are listed.
- What is only constrained can still be installed as a dependency of something
  else. That cannot be known without resolving, so it is not reported.

`NamedParser` is told these uses, and `FileReference` names the constraints.

**`ONBUILD`** instructions [run right after `FROM`](https://docs.docker.com/reference/dockerfile/#onbuild)
in a build that is based on the image, and not in those based on that one. When
stages of the same file are based on it, they run there. Otherwise the image is
for other Dockerfiles, and they run in an assumed stage with the same build
context. A file that is then not found is an unresolved entry like any other. A
Dockerfile in which more than 10,000 of them run is not read.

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

- Constraints for a project (`pip install -c FILE .`) or for names in the
  command, `PIP_CONSTRAINT` and `UV_CONSTRAINT`, constraints for builds, and
  `--override` and `--exclude` of uv.
- `--directory` of uv, and scripts with inline metadata that uv reads like a
  requirements file.
- A file called like constraints below a `requirements` directory stays a
  constraints file, also when a command installs it.
- Scripts and Makefiles that a command runs, Compose files and other CI systems.

## Alternatives considered

- **Let the Dockerfile adapter read the file itself.** The file would not be in
  the coverage, and its packages would look like those of the Dockerfile.
- **A gap for every name that leads to no file.** Builds that export a lockfile
  first would always fail with exit code 3, although the lockfile is scanned.
- **A library for shell syntax.** It would be more exact about syntax, but the
  open questions are about files and variables, and it adds a dependency.
