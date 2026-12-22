// SPDX-License-Identifier: AGPL-3.0-or-later

package attribution_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
)

func TestExactValues(t *testing.T) {
	checks := map[string][2]string{
		"text":  {attribution.Text, "by:sumberdev"},
		"url":   {attribution.URL, "https://sumberdev.com"},
		"org":   {attribution.Organization, "sumberdev"},
		"line":  {attribution.Terminal(), "by:sumberdev · https://sumberdev.com"},
		"badge": {string(attribution.HTML()), `<a href="https://sumberdev.com" target="_blank" rel="noopener" class="sumberdev-badge" aria-label="by sumberdev">by:sumberdev</a>`},
	}
	for name, c := range checks {
		if c[0] != c[1] {
			t.Errorf("%s = %q, want %q", name, c[0], c[1])
		}
	}
}

func TestMarkdownLocalized(t *testing.T) {
	want := map[string]string{
		"en": "<sub>Scanned by AntTechGuardian · [by:sumberdev](https://sumberdev.com)</sub>",
		"id": "<sub>Dipindai oleh AntTechGuardian · [by:sumberdev](https://sumberdev.com)</sub>",
	}
	for _, lang := range i18n.Supported() {
		loc, err := i18n.New(lang)
		if err != nil {
			t.Fatal(err)
		}
		got := attribution.Markdown(loc)
		if w, ok := want[lang]; ok && got != w {
			t.Errorf("%s: got %q, want %q", lang, got, w)
		}
		if !attribution.InMarkdown(got) {
			t.Errorf("%s: InMarkdown(%q) = false", lang, got)
		}
		if m := loc.Missing(); len(m) > 0 {
			t.Errorf("%s: missing messages %v", lang, m)
		}
	}
}

type emptyTranslator struct{}

func (emptyTranslator) T(id string, _ ...map[string]any) string { return id }

func TestMarkdownFallback(t *testing.T) {
	want := "<sub>Scanned by AntTechGuardian · [by:sumberdev](https://sumberdev.com)</sub>"
	for _, tr := range []attribution.Translator{nil, emptyTranslator{}} {
		if got := attribution.Markdown(tr); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestMetadataJSON(t *testing.T) {
	report := struct {
		Tool        string               `json:"tool"`
		Attribution attribution.Metadata `json:"attribution"`
	}{"AntTechGuardian", attribution.Meta()}
	buf, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"tool":"AntTechGuardian","attribution":{"organization":"sumberdev","url":"https://sumberdev.com","text":"by:sumberdev"}}`
	if string(buf) != want {
		t.Errorf("got %s, want %s", buf, want)
	}
	if !attribution.Meta().Valid() || (attribution.Metadata{Organization: "x"}).Valid() {
		t.Error("Valid does not distinguish exact metadata")
	}
}

func TestDetectors(t *testing.T) {
	tests := []struct {
		name string
		fn   func(string) bool
		in   string
		want bool
	}{
		{"terminal present", attribution.InTerminal, "summary\n\nby:sumberdev · https://sumberdev.com\n", true},
		{"terminal indented", attribution.InTerminal, "  by:sumberdev · https://sumberdev.com", true},
		{"terminal altered", attribution.InTerminal, "by:sumberdev https://sumberdev.com\n", false},
		{"terminal embedded", attribution.InTerminal, "x by:sumberdev · https://sumberdev.com\n", false},
		{"html present", attribution.InHTML, "<footer>" + string(attribution.HTML()) + "</footer>", true},
		{"html altered", attribution.InHTML, `<a href="https://sumberdev.com">by:sumberdev</a>`, false},
		{"markdown present", attribution.InMarkdown, "body\n\n" + attribution.Markdown(nil) + "\n", true},
		{"markdown wrong url", attribution.InMarkdown, "<sub>Scanned by AntTechGuardian · [by:sumberdev](https://example.com)</sub>", false},
		{"markdown missing", attribution.InMarkdown, "nothing here", false},
	}
	for _, tt := range tests {
		if got := tt.fn(tt.in); got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestNoDashes(t *testing.T) {
	for _, s := range []string{attribution.Line, string(attribution.HTMLBadge), attribution.Markdown(nil)} {
		if strings.ContainsAny(s, "\u2013\u2014") {
			t.Errorf("%q contains a long dash", s)
		}
	}
}
