<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0042: Upgrade suggestions

- Status: Accepted
- Date: 2026-12-25
- Extended by: [ADR-0057](0057-upgrade-suggestions-per-file.md), [ADR-0073](0073-upgrade-command-without-a-lockfile.md)

This replaces the part of decision 5 of [ADR-0024](0024-explain-and-why.md) that calls the upgrade command unavailable.

## Context

A finding names the fixed versions of its own advisory. That is not yet an answer to "what do I install": the fixed version can be affected by another advisory, be malicious, or be so new that the release cooldown rejects it. The command matters too, because a plain install runs the scripts of every package.

Everything in a suggestion comes from sources that others write: package names from lockfiles, versions from advisories. A suggested command is text that people paste into a shell.

## Decision

**Candidates** are the published fixed versions of all advisories of the package that are above the installed one. Which other versions exist is not known offline, so none is named. In particular, "last affected 1.4.0" does not become "1.4.1".

**Each candidate is judged like an installed version**, by the same code as the scan ([ADR-0013](0013-vulnerability-matching.md), [ADR-0022](0022-release-cooldown.md)), against all advisories of the package. A candidate is rejected when an advisory affects it, calls it malicious or cannot be evaluated for it, when it is a pre-release and the installed version is not, and when it is a Go version with another module path. The lowest one left is the minimum safe version.

**The target** is the lowest of these that passed the cooldown. When the age of none is known to be sufficient, it is the lowest one of unknown age, with the status `age_unknown` and a visible warning. A version known to be too new is never a target. The emergency exemption of the cooldown does not apply: it is an assessment of versions in use, not a reason to recommend one.

**No target** is a normal answer, with its reason. A malicious installed version gets no target, because an upgrade does not repair what it did ([ADR-0028](0028-compromise-guidance.md)). A package from git, a local path or an unreadable source gets none either: its version number does not tell whether it contains the fix ([ADR-0040](0040-packages-from-other-sources.md)). A package from another registry does, because that is often a proxy.

**Commands** exist for npm, pnpm, Yarn, Bun, pip, Poetry, uv, Pipenv, Go and Cargo. The options were read in the documentation of each tool, and each command was run on a small project on 2026-12-25.

- Names and versions must match a strict pattern of letters, digits and a few signs that mean nothing to POSIX shells, PowerShell and cmd.exe, and must not start like an option or a path. Otherwise there is no command. Nothing is escaped, because the shell is not known. The only quoting is around npm scopes, whose `@` is an operator in PowerShell.
- A package gets a command only when the project declares it. For a transitive package, most of these commands would add a new direct dependency, or do nothing. The direct dependencies that bring it in are named instead.
- The graph merges the files of a project, so the manifest next to the lockfile is read again. Aliases, catalogs, extras and similar forms would be overwritten by the command and get none.

**Reports.** `remediations` is part of the JSON report of `scan` and `explain`. Suggestions never influence the exit code.

## Consequences

- For npm the status is `age_unknown` at best, because there is no release index for it ([ADR-0021](0021-release-index.md)).
- Many PyPI packages get `none_usable`, since records with an additional range of git commits cannot be evaluated outside their version range. A scan of the upgraded version would report the same gap. (Since [ADR-0059](0059-git-ranges-next-to-release-ranges.md) this holds only for records without a readable version range.)
- Poetry and Pipenv have no option that stops the build script of a package without a wheel while they resolve it. The command is shown with a warning.
- Whether the registry still offers the version, whether it was yanked, its provenance and its compatibility are not checked, and the output says so.
- A higher version than needed can be suggested when the fix of an old release line is not published as a fixed version.

## Alternatives considered

- **Ask the registry for the available versions.** A scan never uses the network.
- **Suggest the fixed version of the finding's advisory.** It is often affected by a later advisory.
- **Hide the target when its age is unknown.** npm projects would never get a suggestion. The unknown age is shown instead.
- **Escape unusual names.** Correct escaping differs between shells, and hardly any package needs it. A PEP 440 epoch (`1!2.0`) is the known exception; it only costs the command.
- **Overrides for transitive packages.** They change the dependency resolution of the project and need more care than a line of text.
