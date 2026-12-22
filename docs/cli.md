# antguard command-line reference

English | [Bahasa Indonesia](cli.id.md)

> AntTechGuardian is pre-alpha. This page documents the behaviour that is
> already implemented: global flags, configuration, exit codes, language,
> colors, shell completion and project discovery with `antguard scan`.
> Ecosystem adapters and vulnerability matching are not available yet.

## Commands

| Command | Purpose |
| --- | --- |
| `antguard scan [path]` | Find the manifests and lockfiles of a project and report coverage, fail-closed. See [antguard scan](#antguard-scan). |
| `antguard version` | Print version, commit, build date, Go version and platform. The text form always ends with the attribution line `by:sumberdev · https://sumberdev.com`, also with `--quiet`. `--output json` prints a stable JSON object that includes an `attribution` object (`organization`, `url`, `text`). `antguard --version` is equivalent to the text form. See [attribution](attribution.md). |
| `antguard completion bash\|zsh\|fish\|powershell` | Print a shell completion script. `--no-descriptions` omits descriptions. |
| `antguard help [command]` | Show help for any command (same as `--help`). |

Running `antguard` without a command prints the usage to stderr and exits
with code `2`.

## antguard scan

```bash
antguard scan [path] [--output text|json] [--allow-partial]
```

Walks a project directory (default: the current directory), finds its
manifests and lockfiles and hands them to the ecosystem adapters.

> No ecosystem adapter is available yet and vulnerability matching is not
> implemented. Today `scan` inventories the manifests and lockfiles it
> recognizes and reports every one of them as `unsupported`, so a project
> with dependency files exits with code `3`. A completed scan is never a
> clean security result.

**Coverage.** Every candidate file gets one status:

| Status | Meaning | Exit reason |
| --- | --- | --- |
| `scanned` | An adapter parsed the file. | none |
| `unsupported` | The file is a well-known manifest or lockfile (for example `package-lock.json`, `go.mod`, `requirements.txt`, `Cargo.lock`, `.github/workflows/*.yml`, `Dockerfile`) that no adapter supports yet, or a symbolic link with such a name. | `COVERAGE_UNSUPPORTED` |
| `parse_error` | An adapter failed on the file, timed out, panicked, or the file is larger than 64 MiB. | `PARSE_ERROR` |

A walk limit that was hit (more than 64 directory levels, more than one
million entries, a directory that cannot be read) is also a gap, with
reason `SCAN_ERROR`. Files that are neither handled by an adapter nor
well-known manifests are ignored.

**Fail-closed.** Any gap exits with code `3`. `--allow-partial` accepts the
gaps for emergencies: the exit code is then `0`, but the gaps stay listed,
the text summary prints a warning and the JSON report carries
`"allow_partial": true` and `"complete": false`.

**An empty directory** (or one without any manifest or lockfile) exits
with `0` and the summary says that nothing was scanned.

**Safety.** The scanned directory is treated as untrusted:

- All reads go through a handle confined to the target directory, so
  `../` paths and absolute symbolic links cannot reach other files.
- Symbolic links are never followed, also when they point inside the
  target. They are listed under `skipped` with reason `symlink`.
- Named pipes, sockets and devices are never opened (`not_regular`).
- `.git`, `.hg`, `.svn` and `node_modules` are not walked
  (`ignored_dir`): lockfiles, not installed copies, are the source of
  truth.
- No project code and no package manager is ever run.
- File names are printed quoted when they contain control characters.

**Output.** The text summary lists the number of files and packages, the
coverage and every gap (the first 20; all with `--verbose`), and ends with
the attribution line unless `--quiet` is given. `--output json` prints a
JSON object:

| Field | Content |
| --- | --- |
| `tool` | `name` and `version` of antguard. |
| `target` | The path as given on the command line. |
| `summary` | Counts: `files`, `scanned`, `unsupported`, `parse_errors`, `gaps` (also those accepted with `--allow-partial`), `packages`, `direct`, `transitive`. |
| `coverage` | `complete`, `allow_partial` and `files[]` (`path` relative to the target, `ecosystem`, `status`, `detail`), sorted by path. |
| `skipped[]` | Paths that were not walked or read: `path`, `reason` (`symlink`, `ignored_dir`, `not_regular`, `depth_limit`, `entry_limit`, `unreadable`), `incomplete`, `detail`. |
| `exit` | `code` and `reasons[]` (`code`, `exit_code`, `message` naming the file). |
| `attribution` | `organization`, `url`, `text`; always present. |

The JSON report is pre-alpha: fields may still be added before a schema
is published. Paths are always relative to the target.

A missing target, a target that is a file, more than one path or an
invalid `--output` value are usage errors (exit `2`).

## Global flags

| Flag | Meaning |
| --- | --- |
| `--config <file>` | Configuration file. Default: `.antguard.yaml` in the current directory, if it exists. |
| `--lang en\|id` | Interface language. |
| `--ci` | CI mode: non-interactive output without colors. |
| `--no-color` | Disable ANSI colors. |
| `-q, --quiet` | Log errors only. |
| `-v, --verbose` | Log informational messages. |
| `--debug` | Log debug messages. |

`--quiet`, `--verbose` and `--debug` are mutually exclusive. Logs are written
to stderr in `key=value` form and are meant for diagnostics; they are not
translated.

## Configuration

Settings are resolved from these sources. Later sources override earlier
ones:

1. Built-in defaults.
2. The configuration file: `--config`, else `ANTGUARD_CONFIG`, else
   `.antguard.yaml` in the current directory when it exists. A file named
   explicitly must exist. Files larger than 1 MiB are rejected.
3. Conventional environment variables: `CI` (`true`/`1` enables CI mode)
   and `NO_COLOR` (any non-empty value disables colors).
4. `ANTGUARD_*` environment variables.
5. Command-line flags that were given explicitly.

| Key in `.antguard.yaml` | Environment variable | Flag | Default |
| --- | --- | --- | --- |
| `lang` | `ANTGUARD_LANG` | `--lang` | from the system locale |
| `ci` | `ANTGUARD_CI` (and `CI`) | `--ci` | `false` |
| `no_color` | `ANTGUARD_NO_COLOR` (and `NO_COLOR`) | `--no-color` | `false` |
| `log_level` (`error`, `warn`, `info`, `debug`) | `ANTGUARD_LOG_LEVEL` | `-q`, `-v`, `--debug` | `warn` |

Example: with `CI=true` in the environment, `ANTGUARD_CI=false` or
`--ci=false` turns CI mode off again.

Keys that are not listed above are ignored for now, so a file can already
hold settings for features that are still being built. An invalid file or
value exits with code `2` and reason `CONFIG_INVALID`.

## Exit codes

Exit codes are stable and safe to use in scripts and CI:

| Code | Meaning |
| --- | --- |
| `0` | Success: the run completed and no policy failed. |
| `1` | A policy failed. |
| `2` | Usage error: invalid flag, argument, command or configuration. |
| `3` | Incomplete: scan error, unsupported coverage, missing, stale or unverified database, invalid policy, an interrupted run, or an internal error. |

When several conditions occur in one run, the code with the highest
priority wins: `2` > `3` > `1` > `0`. A policy failure never hides
incomplete coverage. Machine-readable reports list every condition under
`exit.reasons[]`, each with a stable `code`:

| Reason | Exit code | Meaning |
| --- | --- | --- |
| `POLICY_FAIL` | 1 | A policy rule failed. |
| `USAGE_ERROR` | 2 | Invalid flag, argument or command. |
| `CONFIG_INVALID` | 2 | Invalid configuration file or value. |
| `COVERAGE_UNSUPPORTED` | 3 | A file or ecosystem in scope is not supported and was not acknowledged. |
| `PARSE_ERROR` | 3 | A supported file failed to parse. |
| `SCAN_ERROR` | 3 | The scan failed for another reason. |
| `DB_MISSING` | 3 | No vulnerability database is available. |
| `DB_STALE` | 3 | The vulnerability database is older than allowed. |
| `DB_UNVERIFIED` | 3 | The vulnerability database could not be verified. |
| `POLICY_INVALID` | 3 | The policy could not be loaded or is invalid. |
| `INTERRUPTED` | 3 | The run was cancelled (for example with Ctrl+C). |
| `INTERNAL_ERROR` | 3 | An unexpected internal error occurred. |

Unknown reasons are treated as `3`, so an unexpected condition never turns
into a success.

### Interrupting a run (Ctrl+C)

The first Ctrl+C (SIGINT) or SIGTERM cancels the running command, which
stops cleanly and exits with code `3` (reason `INTERRUPTED`): an interrupted
run is incomplete and never reports success. A second Ctrl+C terminates the
process immediately with the operating system's default behaviour (on
Unix shells usually status `130`).

## Language

The interface is available in English (`en`) and Indonesian (`id`). The
language is chosen in this order:

1. `--lang`
2. `ANTGUARD_LANG`
3. `lang` in the configuration file
4. the system locale: the first non-empty value of `LC_ALL`,
   `LC_MESSAGES`, `LANG` (for example `id_ID.UTF-8` selects Indonesian)
5. English

An unsupported value given explicitly (`--lang fr`) is a usage error; an
unsupported system locale silently falls back to English. On Windows, set
`--lang` or `ANTGUARD_LANG`, since the Windows display language is not read.

JSON output never changes with the language: field names and reason codes
are always the same.

## Colors and terminals

Colors are only used when the output is a terminal. They are disabled when
output is piped or redirected, when `NO_COLOR` is set, when `TERM=dumb`, with
`--no-color`, and in CI mode.

## Shell completion

```bash
# bash
source <(antguard completion bash)
# zsh
source <(antguard completion zsh)
# fish
antguard completion fish | source
# PowerShell
antguard completion powershell | Out-String | Invoke-Expression
```

Add the line to your shell profile to load completions in every session.
Completion descriptions follow the interface language.
