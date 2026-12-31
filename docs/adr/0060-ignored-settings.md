<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0060: Settings that have no effect

- Status: Accepted
- Date: 2026-12-26, amended 2027-01-01 (items 8 and 9)

## Context

A misspelled key such as `scope.exlude`, an unknown `ANTGUARD_*` variable and the `.antguard.yaml` of a scanned directory were all ignored without a word. The user believes that a setting protects them, or that a file is accepted, and finds out late or never. Errors about the configuration were in English in every language, because the package that reads it does not know the language.

## Decision

1. **Ignored settings are warnings.** They are printed to stderr, name the key or variable and its file, and suggest the closest known name. The exit code stays the same, so a file written for a newer version still works. Under `policy` an unknown key stays an error ([ADR-0026](0026-built-in-policy.md)), and so do the misspelled section names that were errors before.
2. **What counts as ignored comes from the decoder,** which reports the keys that it did not use. A separate list of accepted keys could differ from what is really accepted, such as keys in another case. The known names are needed for suggestions only, and are read from the same structure.
3. **JSON reports carry the warnings** in `config_warnings[]` for `scan`, `explain`, `why` and `db status`, because the log of a CI job is often not kept with the report. The codes are stable; the texts are not part of the report.
4. **Values are never shown.** They can be secrets, above all in a variable that belongs to something else.
5. **The file of a scanned directory is named, not read.** Reading it would let a project decide how it is scanned. The warning appears whenever the file is not the one in use, also when another was chosen with `--config`.
6. **`CI` accepts more ways to say yes** (`yes`, `y`, `on`). CI mode only makes a run stricter. Values that say no in another way than the documented `false` and `0` stay without effect, because they would turn off a CI mode that the file turns on.
7. **Errors carry a message ID.** A package without access to the language returns an error with the ID and data of a catalog message. Its text is English; the command line translates it. Texts of the YAML parser and of the operating system stay as they are.
8. **`.antguard.yml` is named, not read** (`wrong_file_name`). Accepting two names would need a rule for which one wins. When `.antguard.yaml` exists as well, the warning says so, because settings may be spread over both. With `--config` no name is looked up, so there is no warning. An `.antguard.yml` in another scanned directory is an `unused_file`, like item 5.
9. **An invalid value from a variable is reported with the name of the variable,** not with the file, and without the value, for the reason in item 4. Values from the file are still shown.

## Consequences

- Variables that the tests of antguard use are on a list and cause no warning.
- A name that is not close to a known one gets no suggestion. A suggestion is a guess.
- A setting that is valid but applies to nothing is not covered here. The scan report shows the status of exclusions, acknowledgements and exceptions.

## Alternatives considered

- **Make every unknown key an error.** Safer against mistakes, but one file could not be shared by two versions of antguard. It can still be decided later.
- **Read the configuration of the scanned directory when there is no other.** Rejected: scanning an untrusted project would then apply its exclusions.
- **Treat every value of `CI` except `false` as yes.** Some systems set their own name. Left as it is, because it would make runs fail that pass today.
