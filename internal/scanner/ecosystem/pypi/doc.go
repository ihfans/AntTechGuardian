// SPDX-License-Identifier: AGPL-3.0-or-later

// Package pypi is the ecosystem adapter for Python packages (OSV ecosystem
// "PyPI"). It parses files only: no package manager, interpreter or
// network access is ever used.
//
// # Formats
//
//   - requirements*.txt (pip requirements files). A requirement pinned with
//     "==" (without a wildcard) or "===" resolves to one package version
//     and is a direct dependency. Ranges, unpinned names, VCS and URL
//     requirements, local paths and editable installs are reported as
//     unresolved requirements (low confidence): their installed version is
//     not known and none is invented. Extras, environment markers and
//     --hash values are kept as metadata; markers are not evaluated.
//     "-r" and "-c" includes are followed inside the scan root only, with
//     cycle protection; a URL, an absolute path, an environment variable
//     or a path leaving the root is a parse error, so the result is never
//     silently partial. A constraints file pins the version of a
//     requirement that does not pin it itself, as pip does. "# via"
//     annotations written by pip-compile and uv pip compile give the
//     dependency edges and tell direct from transitive packages;
//     without them every pinned line is direct.
//   - *requirement*.txt and every .txt file below a "requirements"
//     directory: the same, but only when the content looks like
//     requirements (see looksLikeRequirements); other texts are
//     [domain.ErrNotDependencyFile]. Files named after constraints are read
//     as constraints and report nothing by themselves.
//   - The same names with the extension .in, the inputs of pip-compile and
//     uv, and .lock, which Rye uses. What a compiled file next to an input
//     accounts for is left to that file (see reqParser.leaveCompiled).
//   - Any other .txt or .in file whose content leaves little doubt, see
//     looksLikeAnyRequirements.
//   - pixi.lock (versions 4 to 7): the packages of PyPI, and one entry
//     without a name for those of conda.
//   - hatch.toml, pixi.toml, uv.toml, tox.toml and tox.ini: what these tools
//     install into environments of their own, like their tables in
//     pyproject.toml. noxfile.py is searched as text and never run.
//   - poetry.lock (lock-version 1.x and 2.x). Scope comes from "groups"
//     (2.1) or "category" (older); "optional = true" packages of the main
//     group are optional. Direct dependencies come from the pyproject.toml
//     next to the lockfile ([tool.poetry.*dependencies],
//     [tool.poetry.group.*], PEP 621 [project]).
//   - uv.lock (schema version 1, any revision). Direct dependencies and
//     their scope come from the workspace members recorded in the
//     lockfile (dependencies, optional-dependencies, dev-dependencies),
//     and from [manifest] requirements of a virtual workspace root.
//   - Pipfile.lock (pipfile-spec 6). "default" is production and "develop"
//     is development; other sections are Pipenv categories with an
//     unknown scope. The lockfile has no dependency relations; direct
//     dependencies come from the Pipfile next to it.
//   - Pipfile: its entries are reported like requirements (pinned or
//     unresolved), except for names that a Pipfile.lock next to it records.
//   - pdm.lock (lock_version 3.x and 4.x). Scope comes from the package
//     groups together with the pyproject.toml groups; direct dependencies
//     come from the pyproject.toml ([project], [dependency-groups],
//     [tool.pdm.dev-dependencies]).
//   - pyproject.toml: the entries of [project], [dependency-groups],
//     [tool.poetry], [tool.pdm.dev-dependencies] and [tool.uv] are reported
//     like requirements, except for names that a poetry.lock, uv.lock or
//     pdm.lock records that covers the file (next to it, or above it with an
//     entry for its directory). An entry that is not locked because its
//     marker excludes every supported Python version, or that uv recorded
//     with a marker that never applies, is left out as well.
//     [tool.uv.sources] and Poetry tables tell which entries come from a
//     repository, URL or path. An unpinned name that a requirements file or
//     Pipenv file next to it lists is left to that file. A file that only
//     configures tools declares nothing. Dynamic dependencies are read from
//     a lockfile resolved with them or from the files named for setuptools
//     or the hatch-requirements-txt plugin.
//     When only code or a plugin knows them, they are an unresolved entry if
//     another dependency file is next to it, and a parse error otherwise.
//     [build-system] requirements and the environments of Hatch, Pixi and
//     Rye are installed on their own, so no lockfile stands for them: they
//     are always reported. Conda packages of Pixi are not PyPI packages;
//     they are one entry without a name for each table.
//   - pylock.toml and pylock.NAME.toml (lock-version 1.0). Direct
//     dependencies come from the pyproject.toml next to it. Only the file
//     without a NAME stands for the declarations of that pyproject.toml.
//   - setup.cfg: the requirements of setuptools, reported like those of a
//     pyproject.toml.
//   - setup.py is searched as text and never run. When it sets
//     dependencies, they are an unresolved entry if another file next to it
//     probably lists them, and a parse error otherwise. The same holds when
//     it leaves the call of setup to other code.
//
// When a lockfile needs a pyproject.toml or Pipfile for its direct
// dependencies and there is none, the relationship of every package is
// left unknown instead of guessed.
//
// Packages installed from a local file or directory (workspace members,
// path dependencies) are first-party code, not registry packages: they get
// no PyPI Package URL, are reported as unresolved path requirements, and
// their own dependencies count as direct dependencies of the project.
// Packages from VCS or URL sources keep their locked version and carry a
// vcs_url or download_url qualifier; packages from a registry other than
// PyPI carry repository_url. Credentials and query strings are removed
// from every URL that is stored.
//
// # Package URLs
//
// Names are normalized as in PEP 503 (lower case, runs of "-", "_" and
// "." replaced by "-") and versions to their canonical PEP 440 form, so
// pkg:pypi/zope-interface@5.4 is the same package in every file.
package pypi
