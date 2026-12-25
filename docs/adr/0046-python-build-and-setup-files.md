<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0046: Python build requirements, tool environments and setup files

- Status: Accepted
- Date: 2026-12-25

## Context

A Python project declares more than what its lockfile holds. A build
installs `[build-system] requires` and runs that code on the machine that
makes the release. Hatch, Pixi and Rye create environments with dependencies
of their own. Older projects declare everything in `setup.cfg` or
`setup.py`, and `pylock.toml` is a lockfile format that several tools write.
A scan that passes over these files looks clean without having looked.

Nearly every project has a build requirement, and nearly none pins it. A
rule that makes this a gap would fail almost every Python scan for something
the format does not even have a lockfile for.

## Decision

**Separate environments.** Build requirements and the environments of Hatch,
Pixi and Rye are reported as in ADR-0011: an exact pin is a package, anything
else is an unresolved requirement that does not change the exit code. They
are reported also when a lockfile or a requirements file of the project has
the same name, because that version is not the one these environments get.
Build requirements are production; the environments of Hatch and Rye are
development; Pixi's own feature is production and its other features are
unknown.

**Hatch.** Fields such as `{matrix:version}` are not filled in. An entry with
one has no version. Every override is listed, whatever its condition.

**Conda.** Pixi declares conda packages next to those of PyPI. The same name
can be other software in the two places, so a table of conda packages is one
unresolved entry without a package name. It is never matched.

**`pylock.toml`** is read as the specification describes it. A version other
than 1.0 and a package without exactly one kind of source are errors. The
file does not say what it was made from: a package is direct when the
`pyproject.toml` next to it declares it, transitive when another package in
the file depends on it, and otherwise the relationship is unknown. Markers
are not evaluated. Only the file without a name in the middle stands for the
declarations of the project, and only for names that it records. An empty or
unreadable one stands for nothing.

**`setup.cfg`** is read by the rules of Python's `configparser` and of
setuptools, with `file:` references inside the scan root.

**`setup.py`** is code. It is searched as text for the names by which
setuptools takes dependencies and for `**` in a call of `setup`, and never
run. Without either it declares nothing, which is the usual one-line file.
Otherwise the rule for `dynamic` fields applies: an unresolved entry
`install_requires (set by code)` when a requirements or Pipenv file, a
lockfile, `setup.cfg` or a `pyproject.toml` next to it probably has the list,
and a gap (`PARSE_ERROR`) when nothing does. Literal lists are not read,
since the code around them can change them.

**A module named `setup.py`** in a package is not a setuptools script, and
often enough it is a module *about* setup files that names every option. It
declares nothing when all of this is certain from its text:

- it is in a package: an `__init__.py` is next to it, or its top level has a
  relative import, which Python refuses in a script;
- `setup`, `setuptools` and `distutils` are not names in its code (texts and
  comments may mention them);
- what runs on import, which is everything outside the bodies of functions,
  calls only a short list of functions such as `dataclass` and `re.compile`,
  and imports no `*`;
- what runs on import does not mention the options, except as attributes of a
  class without bases.

A setuptools script has to call something when it is run, so one that uses an
alias, a function, `if __name__ == "__main__"` or a helper from another file
fails the third condition. Code that cannot be split into tokens with
certainty fails too. All of these stay what they were, a gap or an unresolved
entry, and so does a module that does more on import than the list allows.

**Setup in other code** (amended 2026-12-26). A `setup.py` without these names
can still have dependencies, when it is another file that calls `setup`. When
the text has no call of the `setup` of setuptools, distutils or a wrapper that
takes the same options, the rule above also applies to code that runs and

- uses `setup` under a name given by an assignment, or hands it on. A renamed
  import (`import setuptools as s; s.setup()`) is an ordinary call;
- calls `runpy.run_path`, `runpy.run_module`, `exec` or `execfile`, or only
  loads a module by a name that is computed;
- calls a function of an imported module as a whole statement, or only
  imports a module and does nothing else.

In the last case the files of that module are looked up in the directory of
the `setup.py`, those above it and their `src`, and read as text with what they
import: at most 40 files and three steps. It is a gap when one of them has the
`setup` of setuptools or `runpy.run_*`, then also when the call is there for its
result. When the module is not in the scan the answer is unknown, which is a
gap too, except for the standard library, a list of common libraries, and
relative imports. Code runs when it is outside of functions, or in a function
or class that such code mentions in a statement of this kind.

This is what separates it from an ordinary module of that name, which calls
others for a result, as a decorator, or from its own package. In a trial that
treated 44,000 modules of the standard library and of public projects as if
they were named `setup.py`, 0.3 % would have been a gap. None of the 186 real
files of that name on the same machine was one.

**`hatch-requirements-txt`.** The files this plugin names are read like
those of setuptools, but only when hatchling is the build backend. A custom
metadata hook can add to them, so then the list counts as unknown.

## Consequences

- An ordinary project gets one to five more unresolved lines and the same
  exit code.
- A project whose only declaration is a build requirement now needs the
  advisory database for PyPI. Without one the scan is incomplete.
- A project that computes its dependencies in `setup.py` and has no other
  dependency file was reported without any dependencies. It is a gap now.
- The search of `setup.py` can be deceived by code that hides the names. It
  finds ordinary code, not an attack on the scanner.
- An ordinary module named `setup.py` can still be a gap, for example outside
  of a package or when it registers something on import.
- A `setup.py` that starts another program (`subprocess`, `os.system`), or uses
  the result of a function that is not in the scan, is not seen as a gap.
- `hatch.toml`, `pixi.toml`, `pixi.lock` and the lockfiles of Rye are not
  recognised. ADR-0052 adds them.
