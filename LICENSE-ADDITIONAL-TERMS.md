# Additional Terms under Section 7 of the GNU Affero General Public License v3

> **DRAFT: pending legal review. Not legally binding until reviewed.**
>
> This text is a working draft prepared by the maintainers. It has not yet been
> reviewed by legal counsel and may change before the first public release.

AntTechGuardian is licensed under the GNU Affero General Public License,
version 3 or (at your option) any later version (`AGPL-3.0-or-later`), see
[LICENSE](LICENSE). As permitted by Section 7(b) of that license, the
following additional terms apply to the Program and to any work based on it.

## Terms

1. **Attribution.** Any interactive user interface, web dashboard, generated
   HTML report, or other visual output produced by this Program or any work
   based on it MUST display the attribution notice `by:sumberdev` as a
   visible, legible, clickable hyperlink to <https://sumberdev.com>.
   Command-line output MUST include the text
   `by:sumberdev · https://sumberdev.com` in the version output and in
   non-quiet summary output.

2. **Appropriate Legal Notices.** The attribution notice is part of the
   Appropriate Legal Notices of the Program. It MUST NOT be removed, hidden,
   obscured, or altered in conveyed copies or in versions made available to
   users over a network.

3. **No trademark grant.** These terms do not grant any right to use the
   names "AntTechGuardian", "antguard" or "sumberdev", or their logos, except
   as required to comply with item 1. See [TRADEMARK.md](TRADEMARK.md).

4. **Commercial license.** Removal or modification of the attribution notice
   is permitted only under a separate commercial license from sumberdev. See
   [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).

## Where the notice appears

For clarity, the attribution notice is expected in the following places:

| Surface | Form of the notice |
| --- | --- |
| HTML report | Clickable `by:sumberdev` badge in the footer, linking to `https://sumberdev.com` |
| Web dashboard | Clickable `by:sumberdev` badge in the footer of every page and on the "About" page |
| Terminal | `by:sumberdev · https://sumberdev.com` at the end of the summary (may be hidden with `--quiet`, always present in `antguard version`) |
| Markdown / pull request comments | `<sub>Scanned by AntTechGuardian · [by:sumberdev](https://sumberdev.com)</sub>` |
| JSON / SARIF / SBOM | Tool metadata fields (for example `tool.driver.organization`, `metadata.tools`) contain `sumberdev` and its URL |
| API | Attribution field in the `/api/v1/about` metadata endpoint |

The badge text must be exactly `by:sumberdev` and the link exactly
`https://sumberdev.com`. It must not be hidden with CSS, shrunk until
unreadable, or replaced with other text.

## Open questions for legal review

- Copyleft licenses generally do not reach the *output* of a program. Whether
  an attribution requirement on generated reports (HTML, Markdown, SARIF and
  similar) is enforceable under Section 7(b) is uncertain. Section 7 also
  allows recipients to remove "further restrictions" that are not permitted.
  Trademark policy and the commercial license are the fallback enforcement
  paths.
- Exact wording of item 1 for non-visual surfaces (JSON, SARIF, SBOM, API).

## Scope

These additional terms apply to the source code of AntTechGuardian. They do
not apply to third-party data sources displayed by the Program (each keeps its
own license and attribution), nor to the report JSON Schemas and format
specifications, which are intended to be published under Apache-2.0 so that
other tools can implement them freely.
