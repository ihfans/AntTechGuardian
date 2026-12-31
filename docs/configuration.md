<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Configuration

English | [Bahasa Indonesia](configuration.id.md)

`antguard` works without configuration. This page shows the settings you are likely to need. The [reference](cli.md#configuration) has the table of every key with its environment variable, flag and default.

## Where settings come from

Settings are read from a file named `.antguard.yaml`. Environment variables override the file, and flags override both. A file named `.antguard.yml` is not read, and a warning says so.

> **The file is looked up in the directory where you run `antguard`, not in the directory you scan.** `antguard scan ./shop` does not use `shop/.antguard.yaml`; a warning says so. A project should not decide by itself how it is scanned. If you trust the file, run `cd shop && antguard scan`, or name the file: `antguard scan ./shop --config shop/.antguard.yaml`.

> **Watch for warnings.** An unknown key has no effect. `antguard` names it on standard error, with the key that you probably meant, and lists it in JSON reports under `config_warnings`:
>
> ```text
> Warning: /home/you/shop/.antguard.yaml: unknown key scope.exlude is ignored; did you mean scope.exclude?
> ```
>
> The exit code does not change. Only an unknown key in `policy` is an error.

Lists such as `scope`, `policy` or `registries` can be set only in the file.

## Accept a file that antguard cannot read

A manifest or lockfile of an unsupported format makes the scan end with exit code `3`. If you do not need it checked, say so for this one file:

```yaml
# .antguard.yaml
scope:
  acknowledge_unsupported:
    - path: .vscode/extensions.json
      reason: Editor recommendations, not a dependency of the product
      expires: 2027-03-15
```

`path` is relative to the scanned directory. `expires` may be at most 90 days ahead; on that day the scan ends with `3` again, so that somebody looks at the decision. The file stays visible in the report.

## Leave a path out

For files that are broken on purpose or belong to somebody else:

```yaml
scope:
  exclude:
    - path: testdata/broken/      # a directory ends with a slash
      reason: Malformed lockfiles for the parser tests
      expires: 2027-03-15
```

Nothing below the path is read, so its vulnerabilities are not reported either. Patterns such as `*` are not allowed. Prefer an acknowledgement when the file is only unsupported.

## Change when a scan fails

```yaml
policy:
  fail_severity: medium           # critical, high (default), medium or low
minimum_release_age: 7d           # default 3d; 0 turns the cooldown off
```

`critical` is the most tolerant value. Malicious packages, exploited vulnerabilities and findings without a rating always fail. Exceptions for a single version exist for the release cooldown and for dependency confusion, not for vulnerabilities; see [policy](policy.md#settings). The cooldown needs a [release index](release-cooldown.md#filling-the-release-index).

## Use private registries

```yaml
registries:                       # packages may come from these only
  npm:
    - https://registry.npmjs.org
    - https://npm.example.com/repository/internal
public_mirrors:                   # serves the same packages as the public registry
  pypi:
    - https://repo.example.com/api/pypi/pypi-public
internal_packages:                # must never come from a public registry
  npm:
    - "@acme/*"
```

- `registries` replaces the default, so list the public registry too if you use it. Without it, packages from your own registry are reported by the [lockfile checks](cli.md#lockfile-integrity).
- `public_mirrors` is only for a pure copy of the public registry. See [public mirrors](cli.md#public-mirrors).
- `internal_packages` turns on the check for [dependency confusion](cli.md#dependency-confusion).

The keys are `npm`, `pypi` and `cargo`. URLs use `https` and contain no password.

## Database age and air-gapped machines

```yaml
db:
  max_age: 36h                    # replaces the limits of 24 hours and 3 days
  mode: online                    # or airgapped, which requires max_age
```

A longer `max_age` means that you learn later about malicious packages. The report shows that the limit was relaxed. A `max_age` of 24 hours or less relaxes nothing. See [freshness](cli.md#freshness) and [air-gapped mode](cli.md#air-gapped-mode). In air-gapped mode, messages about missing or old data name `antguard db import` instead of `antguard db update`.

## Interface

```yaml
lang: id                          # en or id; default: the language of the system
no_color: true
log_level: warn                   # error, warn, info or debug
ci: false
```

These are usually set by flag or environment variable instead, for example `ANTGUARD_LANG=id`.

## Environment variables

Every key above that is not a list has a variable: `ANTGUARD_` and the key in capitals, with `_` for the dot, such as `ANTGUARD_DB_MAX_AGE` or `ANTGUARD_MINIMUM_RELEASE_AGE`. The exception is `policy.fail_severity`, which only the file can set. `ANTGUARD_CONFIG` names the configuration file. Switches accept `true`, `false`, `1` and `0`. A variable with an unknown name has no effect, and a warning names it.

Variables that do not belong to `antguard` also have an effect:

| Variable | Effect |
| --- | --- |
| `CI` | `true`, `1`, `yes`, `y` or `on` turns on CI mode; `false` or `0` turns it off. Other values are ignored |
| `NO_COLOR` | Any value turns colors off. So does `TERM=dumb` |
| `LC_ALL`, `LC_MESSAGES`, `LANG` | Interface language when none is set |
| `XDG_CACHE_HOME` (Linux) | Parent directory of the default database directory instead of `~/.cache` |
| `HTTPS_PROXY`, `NO_PROXY` | Proxy for `antguard db update`, see [network behaviour](network.md#proxies-and-certificates) |

## Errors

An invalid value stops the run with exit code `2`, an invalid `policy` section with `3`. The message names the file and the key. When the value comes from an environment variable, it names the variable instead of the file and does not show the value:

```text
Error: invalid configuration: /home/you/shop/.antguard.yaml: invalid minimum_release_age: 3 has no unit (write 3d for days)
Error: invalid configuration: ANTGUARD_DB_MAX_AGE: invalid db.max_age: (value not shown) is not a duration such as 7d or 36h
```

**Whoever can change `.antguard.yaml` can hide problems.** Review it like code.
