# Attribution notice

English | [Bahasa Indonesia](attribution.id.md)

AntTechGuardian is licensed under AGPL-3.0-or-later with
[additional terms](../LICENSE-ADDITIONAL-TERMS.md) (draft, pending legal
review). Those terms require every output surface to carry the attribution
notice `by:sumberdev`, linking to `https://sumberdev.com`. The badge text
and the link are fixed: they are never translated, shortened, restyled or
hidden.

## Where it appears today

| Surface | Form | Status |
| --- | --- | --- |
| `antguard version` (text) | Last line: `by:sumberdev · https://sumberdev.com`, in every language, also with `--quiet` | Available |
| `antguard --version` | Same as the text form above | Available |
| `antguard version --output json` | `attribution` object: `{"organization": "sumberdev", "url": "https://sumberdev.com", "text": "by:sumberdev"}` | Available |
| Terminal scan summary (`antguard scan`) | Same line at the end of the summary (hidden with `--quiet`) | Available |
| HTML report, web dashboard | Clickable badge, see below | Not yet implemented |
| Markdown, pull request comments | `<sub>Scanned by AntTechGuardian · [by:sumberdev](https://sumberdev.com)</sub>` (prefix translated, for example `Dipindai oleh AntTechGuardian`) | Helper available, no Markdown report yet |
| JSON, SARIF, SBOM, API | Tool metadata with organization `sumberdev` and its URL | Available in `antguard version --output json` and `antguard scan --output json` (`attribution`, and `tool.organization` and `tool.url`); SARIF, SBOM and API not yet implemented |

Example:

```text
$ antguard version
AntTechGuardian
  Version    : 0.0.0-dev
  Go version : go1.27.5
  Platform   : darwin/arm64

by:sumberdev · https://sumberdev.com
```

## HTML badge

HTML surfaces embed this exact anchor:

```html
<a href="https://sumberdev.com" target="_blank" rel="noopener"
   class="sumberdev-badge" aria-label="by sumberdev">by:sumberdev</a>
```

Self-contained SVG badges live in [`assets/badge/`](../assets/badge/):
`by-sumberdev-light.svg` for light backgrounds and `by-sumberdev-dark.svg`
for dark backgrounds. They use no external fonts, images or links, carry
`role="img"` and a `<title>`, and their text to background contrast meets
WCAG AA (at least 4.5:1). The test suite computes the contrast ratio from
the colors in the SVG files.

## For contributors

All surfaces take the notice from the package
`internal/reporting/attribution` instead of writing the text themselves:

- `attribution.Terminal()` returns the terminal line.
- `attribution.HTML()` returns the anchor as `template.HTML`.
- `attribution.Markdown(localizer)` returns the Markdown notice in the
  interface language (catalog key `attribution_markdown_prefix` in
  `locales/<lang>/attribution.toml`).
- `attribution.Meta()` returns a struct to embed in machine-readable
  output under the field name `attribution`.

Every new output surface must have a test that the notice is present. The
helpers `attribution.InTerminal`, `attribution.InHTML`,
`attribution.InMarkdown` and `Metadata.Valid` make that a one-line check.
