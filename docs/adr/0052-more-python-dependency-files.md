<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0052: Requirements files of any name, inputs, and tool files of Python

- Status: Accepted
- Date: 2026-12-25

## Context

After ADR-0046 and ADR-0051 some Python projects still looked as if they had
no dependencies, with complete coverage and exit code 0: those with only a
`requirements.in`, those with pins in `deps/prod.txt`, and those that declare
everything in `pixi.toml`, `tox.ini` or another file of a tool.

pip reads a requirements file of any name, so no list of names is complete.
Most `.txt` files are something else, though, and a word list is a valid
requirements file for pip. A text that is taken for a broken requirements file
makes the scan fail with exit code 3.

## Decision

**Any `.txt` and `.in` file is looked at.** Where the name says nothing, more
is asked of the content than in ADR-0051. A file is a requirements file when

- a line has a sign that hardly any other text has (an exact pin, an include
  of a `.txt` or `.in` file, an index option, a repository, `name @ URL`,
  `--hash`), and at least half of the lines could be requirements; or
- a line has a range of versions and every line could be a requirement; or
- the file or its directory is named after a list of dependencies (`deps`,
  `dependencies`, `reqs`), the file not after another package manager
  (`apt.txt`), and every line could be a requirement.

Such a file is then read by the usual rules, and a line that cannot be read is
a gap. Any other text is not mentioned in the report, not even under
`skipped`: every `robots.txt` would be there. Symbolic links with such names
are no gap. A file over the size limit is listed under `skipped`. The first
64 KiB decide whether the rest is read. Constraints files, the metadata of
installed packages (`*.egg-info`, `*.dist-info`) and `site-packages` are left
out.

**Inputs.** Files with `requirement` in the name or below a `requirements`
directory follow ADR-0051 also with the extension `.in`. An entry of an input
is left out when a requirements file or `pylock` file next to it accounts for
it. For an input below a `requirements` directory the directory above it
counts as well. An entry without a version is accounted for by any of these
files that lists the name. An exact pin, URL or path is accounted for only by
a file that was compiled from the input (it has the same name, or names the
input in a comment), or that has the same version. Otherwise a pin would
disappear because of a file for something else. An input that cannot be read
is no gap when there is a file compiled from it.
In a directory with more than 200 `.txt`, `.lock` and `.toml` files only those
called like the input are compared. Every input reads its neighbours, so the
work would otherwise grow with the square of the number of files. The entries
that another file accounts for are then listed without a version.

**Lockfiles in the format of pip.** `*requirement*.lock` and `.lock` files
below `requirements` are read like the `.txt` files of ADR-0051. Rye writes
`requirements.lock` and `requirements-dev.lock`. The content is checked
because Helm 2 has a `requirements.lock` as well.

**`pixi.lock`** versions 4 to 7 are read; the format is defined by the code of
Pixi. The PyPI packages of all environments and platforms are reported without
a scope. Conda packages are one entry without a name, as in ADR-0046. What the
lockfile has is not repeated from the manifest next to it.

The lockfile integrity rules treat it like the other lockfiles of Python: a
package from an index needs a hash there. One from a plain URL has none.

**Files of tools.** `hatch.toml`, `pixi.toml` and `tox.toml` are read like the
tables of these tools in `pyproject.toml`, `[tool.tox]` included. The settings
of a `hatch.toml` also replace those of `[tool.hatch]` when the files of
`hatch-requirements-txt` are looked up. `uv.toml` can only add build
dependencies (`extra-build-dependencies`), which are read there and in
`[tool.uv]`. For the lockfile integrity rules these files, `tox.ini` and
`noxfile.py` are manifests, like `pyproject.toml`: they are not judged as if
they said what is installed.

**tox.** `requires` and every `deps` are development dependencies, whatever
the condition in front of a line. Constraints are not applied: which
environment they are for is not followed. A line that cannot be read and a
requirements file that does not exist are unresolved entries, not gaps,
because they are about the tests. `tox.ini` without a section of tox is a file
of other tools and declares nothing.

**`noxfile.py`** is code. When its text installs something, the report has the
unresolved entry `session.install (set by code)`.

## Consequences

- Projects with such files get packages and findings that were missing. Their
  exit code can change from 0 to 1 or 3.
- A project with a `tox.ini` or `noxfile.py` gets more unresolved entries.
- A repository without a commit in a `tox.ini` is no `AG-LOCK-002` finding, as in
  `pyproject.toml`. It stays in the report as an unresolved entry. A project
  whose only failing finding was that one passes the policy.
- A list of single words in a directory named `deps` is read as requirements.
  It adds unresolved entries, not findings about versions.
- A list of bare names in a file without a telling name, such as
  `install/names.txt`, is still not recognised by its content. ADR-0061 finds
  it when a command names it.
- An excluded directory with only such texts is reported as excluded with an
  incomplete list, because nobody looked at them.
- A file that `setup.cfg` or `pyproject.toml` names for an extra is read on its
  own when it is recognised, so its packages count as production.
- Every `.txt` and `.in` file is opened. On 50 public repositories no text was
  taken for requirements by mistake, and scans that found nothing new took at
  most a few tenths of a second longer.

## Not covered

- `pixi.lock` before version 4, `mojoproject.toml`, the script metadata of a
  `noxfile.py`, and requirements files with other extensions that no command
  names (ADR-0061).

## Alternatives considered

- **More directory names.** There is always another one.
- **Report every `.txt` file that is not a dependency file.** The list would
  hide what matters.
- **Follow the names in `Dockerfile` and CI commands.** This finds files of any
  name, but needs a reader for shell commands. ADR-0061 adds it.
- **Report `tox.ini` and `noxfile.py` as unsupported.** Most Python projects
  have one, so most scans would fail for the tools of their tests.
