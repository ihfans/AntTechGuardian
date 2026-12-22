# Translating AntTechGuardian

Every user-facing string of the `antguard` CLI comes from a message catalog
under [`locales/`](../locales). There is one directory per language and one
TOML file per feature:

```text
locales/
  en/cli.toml          # root command, global flags, help layout, errors
  en/version.toml      # "version" command
  en/completion.toml   # "completion" command
  id/...               # the same files, in Indonesian
```

Official languages are English (`en`, the fallback) and Indonesian (`id`).
Both must always contain exactly the same message IDs.

## Rules

- Add a message to `en` and every other official language in the same
  change. `go test ./locales` fails if a message is missing, empty, defined
  twice, or uses different `{{.Placeholders}}` than English.
- Message IDs are flat, lowercase and prefixed by feature
  (`version_label_go`). They are shared across files of one language.
- Keep template placeholders such as `{{.Command}}` unchanged.
- Do not translate machine-readable output: JSON field names, reason codes
  (`POLICY_FAIL`), flag names and command names stay as they are.
- Advisory texts from vulnerability databases are shown in their original
  language and are not part of the catalogs.
- Every catalog starts with the SPDX license header comment.

## Adding a language

1. Copy `locales/en` to `locales/<code>` (ISO 639-1, for example `de`) and
   translate the values.
2. Add the code to the official list in `internal/i18n` only when the
   translation is complete and has a maintainer; otherwise it is not
   offered by `--lang`.
3. Run `make test`.
