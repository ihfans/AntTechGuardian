// SPDX-License-Identifier: AGPL-3.0-or-later

// Package attribution renders the "by:sumberdev" attribution notice that
// every AntTechGuardian output surface must carry, as required by the
// additional terms of the license (see LICENSE-ADDITIONAL-TERMS.md).
//
// The badge text and the link are fixed: they are never translated,
// shortened or restyled. Only the Markdown prefix ("Scanned by
// AntTechGuardian") is localized through the i18n catalogs.
package attribution

import (
	"html/template"
	"strings"
)

const (
	// Text is the exact badge text.
	Text = "by:sumberdev"
	// URL is the exact link target of the badge.
	URL = "https://sumberdev.com"
	// Organization is the organization name used in machine-readable
	// tool metadata (for example SARIF tool.driver.organization).
	Organization = "sumberdev"

	// Line is the attribution line printed by terminal surfaces.
	Line = Text + " · " + URL

	// HTMLBadge is the exact anchor every HTML surface embeds.
	HTMLBadge template.HTML = `<a href="` + URL + `" target="_blank" rel="noopener" class="sumberdev-badge" aria-label="by sumberdev">` + Text + `</a>`

	// markdownPrefixID is the catalog message holding the localized
	// Markdown prefix.
	markdownPrefixID = "attribution_markdown_prefix"
	// markdownPrefixFallback is used when no translator is given or the
	// catalog lacks the message, so the notice is never lost.
	markdownPrefixFallback = "Scanned by AntTechGuardian"
)

// Translator is the subset of *i18n.Localizer used here.
type Translator interface {
	T(id string, data ...map[string]any) string
}

// Terminal returns the plain attribution line for terminal output, without
// a trailing newline. Color must never be applied in a way that hides it.
func Terminal() string { return Line }

// HTML returns the badge anchor for HTML reports and dashboards.
func HTML() template.HTML { return HTMLBadge }

// Markdown returns the attribution notice for Markdown surfaces such as
// pull request comments, with the prefix in the translator's language:
//
//	<sub>Scanned by AntTechGuardian · [by:sumberdev](https://sumberdev.com)</sub>
func Markdown(tr Translator) string {
	prefix := markdownPrefixFallback
	if tr != nil {
		if p := strings.TrimSpace(tr.T(markdownPrefixID)); p != "" && p != markdownPrefixID {
			prefix = p
		}
	}
	return "<sub>" + prefix + " · [" + Text + "](" + URL + ")</sub>"
}

// Metadata is the attribution carried in machine-readable outputs (JSON,
// SARIF, SBOM, API). Reporters embed it as a field; its JSON names are a
// stable contract.
type Metadata struct {
	Organization string `json:"organization"`
	URL          string `json:"url"`
	Text         string `json:"text"`
}

// Meta returns the attribution metadata.
func Meta() Metadata {
	return Metadata{Organization: Organization, URL: URL, Text: Text}
}

// Valid reports whether m carries the exact attribution values.
func (m Metadata) Valid() bool { return m == Meta() }

// InTerminal reports whether out contains the terminal attribution line on
// a line of its own. Tests of terminal surfaces use it.
func InTerminal(out string) bool {
	for l := range strings.Lines(out) {
		if strings.TrimSpace(l) == Line {
			return true
		}
	}
	return false
}

// InHTML reports whether doc contains the exact badge anchor.
func InHTML(doc string) bool { return strings.Contains(doc, string(HTMLBadge)) }

// InMarkdown reports whether doc contains a Markdown attribution notice
// in any language: a <sub> element ending with the exact badge link.
func InMarkdown(doc string) bool {
	suffix := " · [" + Text + "](" + URL + ")</sub>"
	for l := range strings.Lines(doc) {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "<sub>") && strings.HasSuffix(l, suffix) &&
			strings.Contains(l, "AntTechGuardian") {
			return true
		}
	}
	return false
}
