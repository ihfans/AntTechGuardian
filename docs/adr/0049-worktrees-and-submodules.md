<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0049: History of linked worktrees and submodules

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

The guidance for malicious packages reads the git history of a lockfile ([ADR-0028](0028-compromise-guidance.md)). In a linked worktree and in a submodule `.git` is not a directory but a file such as `gitdir: /home/me/app/.git/worktrees/fix`. Until now the date was "unknown" there.

The scanned directory is untrusted. Somebody who makes an archive can put any path into that file, and following it blindly would read other repositories or other files of the user. On the other hand a real worktree does point outside of the scanned directory, so the location of the target cannot decide.

## Decision

1. **The target must point back.** Whoever made the scanned directory cannot write outside of it. The target is used only if it names the work tree itself:

   | Kind | Recognized by | Proof |
   | --- | --- | --- |
   | Linked worktree | The target has a file `commondir` | The target is `DIR/worktrees/NAME`, `commondir` is `../..`, and its file `gitdir` names `.git` in the work tree. The repository is `DIR` |
   | Submodule | No `commondir` | `core.worktree` in its `config` is the work tree, or in `config.worktree` when `extensions.worktreeConfig` is set |

   Directories are compared by identity in the file system, not by spelling.
2. **`commondir` is never a free path.** Any value but `../..` is refused, so it cannot lead to another repository. The work tree must not be the directory `worktrees` that holds the target, nor lie below it. Otherwise a scanned directory with that name, or inside a directory with that name, could contain the whole proof while the repository is above it.
3. **A link into the scanned directory is allowed.** Both sides can be made up there, but all reads stay in the scanned directory, as with a made-up `.git` directory.
4. **Before the proof** only the files named above are read, at most 1 MiB each, regular files only and without following symbolic links inside of the target. A failure is reported without a path or content. The check ends after 5 seconds.
5. **Paths that are not even looked up.** On Windows, looking up `\\server\share` sends the login of the user to that server. Network paths are refused unless the work tree is on the same share. Device paths, paths relative to a drive, and names with a colon are refused too.
6. **After the proof** the reader works as before, confined to the one repository directory. `HEAD` comes from the worktree, everything else from the repository. Hooks, attributes, alternates and replace refs are not read.
7. **The configuration is data.** Only `core.worktree` and `extensions.worktreeConfig` are read. Includes are not followed, and a file that cannot be parsed proves nothing.

Everything else stays "unknown" with the reason `git_file`: a worktree or submodule that was moved or copied without `git worktree repair`, one that is mounted at another path in a container, a repository made with `--separate-git-dir`, a work tree inside the directory `worktrees` of a bare repository, and a work tree set through an included file. Alternates, reftable and SHA-256 repositories remain unknown as before.

## Consequences

- Dates are now known for worktrees and submodules that git made in place. The reason `git_file` in the JSON report is less frequent and means "not confirmed".
- The path in `.git` is looked up before it is proven. That reveals nothing in the report, but on a system with an automounter it can make the system contact a server. Git does the same.
- A submodule cloned with `--reference` borrows objects and is reported with missing objects.
- Checked against the layouts that git 2.50 writes: absolute and relative worktrees, submodules, submodules inside of worktrees, worktrees of submodules, and sparse submodules.

## Alternatives considered

- **Follow targets inside of the scan target only.** Rejected: it excludes nearly every real worktree, and a submodule that is scanned alone.
- **Accept any target that looks like a git directory.** Rejected: an archive could name any repository of the user.
- **Check the owner of the files, as git does.** Rejected as the only check: the scanned directory and the other repositories usually belong to the same user.
- **Ask the user to confirm the path.** Rejected: scans run unattended, and the question would be hard to answer.
