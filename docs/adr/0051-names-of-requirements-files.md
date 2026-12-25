<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0051: Names of pip requirements files

- Status: Accepted
- Date: 2026-12-25

## Context

pip reads a requirements file of any name. The scanner knew only
`requirements*.txt`. A project that keeps its pins in `requirements/prod.txt`
or `dev_requirements.txt` was reported with no packages, complete coverage and
exit code 0, which is the worst answer a scanner can give.

These names are not reserved. `requirements/` is also a directory for product
requirements, and `system-requirements.txt` may be a page of prose. The scanner
picks files by name before it opens them, and a picked file that cannot be
parsed makes the scan incomplete (exit code 3). Adding the names to the list
would therefore fail projects for a text that never was a dependency file.

## Decision

**Two kinds of names.** `requirements*.txt` is certain and always parsed. A
`.txt` file with `requirement` in its name, or anywhere below a directory
named `requirements`, in any letter case, is uncertain: the adapter looks at
the content first.

**The boundary.** pip rejects a file with one bad line, so "pip accepts it"
cannot tell a broken requirements file from prose. The question is which
failures must be seen. A file is something else only when both are true:

- no line starts with a sign of a requirements file: an exact pin
  (`name==1`), an option of pip, a repository, `name @ URL`, a variable, or
  `--hash`;
- fewer than half of the lines could be a requirement. Names, ranges, URLs and
  paths without spaces count, and so do `name=1.0` and `name 1.0`, which
  `conda` and `pip list` write and pip rejects.

Comments, template tags and merge markers are not counted. An empty file is an
empty requirements file. Text in UTF-16 is not judged and goes to the parser,
which fails. Everything that is not "something else" is parsed by the same
rules as `requirements.txt`, and a failure is a gap. A file that cannot be
opened, is too large or is a symbolic link is a gap as well, because nobody
looked at the content.

**It stays in the report.** A file that is something else is listed under
`skipped` with the reason `not_dependency_file`. It is not a gap and does not
change the exit code. The scanner accepts this answer from an adapter only for
uncertain names.

**Constraints.** `constraints.txt` and similar names install nothing. Below
`requirements/` such a file is read as constraints: it adds no packages and no
unresolved entries. Elsewhere it is read only when a file names it with `-c`.
When a file is named with both `-c` and `-r`, both apply.

**Includes.** A file that another file includes is still read on its own,
because the scan cannot know which one is installed. Packages are merged by
file and line, so none is counted twice. A file that is only used with `-c`
but has an ordinary name is reported like a requirements file.

**Scope.** Names such as `dev`, `test` and `docs` do not set a scope, as with
`requirements-dev.txt`. The scope stays unknown and counts as production
(ADR-0034).

**Files next to a manifest.** The rules of ADR-0011 and ADR-0046 for "another
dependency file next to it" now include these names, and the files directly in
a `requirements` directory next to the manifest. Such a file counts only when
it lists at least one requirement or is broken; prose, an empty file and
constraints do not count.

**Inputs of pip-tools** (changed by ADR-0052)**.** `.in` files are not read. Next to a compiled `.txt`
they would only add unresolved entries for packages whose version is known.

## Consequences

- Projects with such files get the packages and findings that were missing, so
  their exit code can change from 0 to 1 or 3.
- A `setup.py` or a `dynamic` field whose list is in `requirements/base.txt`
  is an unresolved entry now and no longer a gap, since that file is read.
- Packages in a file that `setup.cfg` or `pyproject.toml` names for an extra
  were optional. They count as production when the scan also reads the file on
  its own, as was already the case for `requirements-test.txt`.
- A text that consists mostly of single words or paths is read as
  requirements. It adds unresolved entries, not findings about versions.
- A list such as "Python >= 3.8" on most lines, with a title that is not a
  requirement, looks like a broken requirements file and is a gap. The project
  can exclude the path.
- A project with only `.in` files, or with requirements files in directories
  of other names, still looks as if it had no dependencies. ADR-0052 changes
  this.

## Alternatives considered

- **Add the names and always parse.** Prose would make scans fail.
- **Ignore every file that does not parse.** One typing error in
  `requirements/prod.txt` would hide all of its packages.
- **Look at the content of every `.txt` file.** It would find any name, but a
  word list is a valid requirements file for pip.
- **A warning instead of a gap for unreadable files.** A scan that could not
  read the pins would still exit with 0.
- **Set the scope from the name.** It would lower the scope of packages on the
  word of a file name, and differ from `requirements-dev.txt`.
