// SPDX-License-Identifier: AGPL-3.0-or-later

package pkgpattern

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

const (
	npm   = domain.EcosystemNPM
	pypi  = domain.EcosystemPyPI
	cargo = domain.EcosystemCratesIO
)

func TestMatch(t *testing.T) {
	tests := []struct {
		eco     domain.Ecosystem
		pattern string
		text    string
		yes, no []string
	}{
		{npm, "@acme", "@acme/*", []string{"@acme/a", "@Acme/B"}, []string{"@acme-corp/a", "acme", "@acme", "@acme/", "x@acme/a"}},
		{npm, "@acme/*", "@acme/*", []string{"@acme/a"}, []string{"@acmes/a"}},
		{npm, "@acme/ui*", "@acme/ui*", []string{"@acme/ui-x", "@acme/uikit"}, []string{"@acme/ui", "@acme/x"}},
		{npm, "@acme/utils", "@acme/utils", []string{"@acme/utils"}, []string{"@acme/utils-x"}},
		{npm, "acme-*", "acme-*", []string{"acme-a", "ACME-a"}, []string{"acme", "acme-", "acmes", "@x/acme-a", "acme_a"}},
		{npm, "left", "left", []string{"left"}, []string{"left-pad"}},
		{pypi, "Acme_*", "acme-*", []string{"acme.utils", "ACME--utils", "acme_x"}, []string{"acme", "acmeutils"}},
		{pypi, "Acme.Utils", "acme-utils", []string{"acme_utils", "acme-utils"}, []string{"acme-utils2"}},
		{cargo, "acme_core", "acme-core", []string{"acme-core", "acme_core"}, []string{"acme-core2"}},
		{cargo, "acme-*", "acme-*", []string{"acme_core"}, []string{"acme"}},
	}
	for _, tt := range tests {
		p, err := Parse(tt.eco, tt.pattern)
		if err != nil {
			t.Errorf("%s: %v", tt.pattern, err)
			continue
		}
		if p.String() != tt.text {
			t.Errorf("%s: String = %q, want %q", tt.pattern, p, tt.text)
		}
		for _, n := range tt.yes {
			if !p.Match(n) {
				t.Errorf("%s does not match %q", tt.pattern, n)
			}
		}
		for _, n := range tt.no {
			if p.Match(n) {
				t.Errorf("%s matches %q", tt.pattern, n)
			}
		}
	}
	if (Pattern{}).Match("") {
		t.Error("the zero pattern matches")
	}
}

func TestParseRejects(t *testing.T) {
	for eco, patterns := range map[domain.Ecosystem][]string{
		npm: {
			"", "*", "**", "@", "@*", "@/x", "@acme*", "@acme-*", "@acme/", "@acme/a/b", "acme/utils", "acme*", "a-*", "-*",
			"*-acme", "acme-*-x", "acme-**", "@*/x", " acme", "acme utils", "acme-utils@1.0.0", "acm\u00e9", "^acme", "acme-[ab]", "https://npm.example.com",
			strings.Repeat("a", 300),
		},
		pypi:                  {"@acme", "acme*", "acme-", "a.*", "-acme", "acme[extra]", "acme==1.0", ".*"},
		cargo:                 {"@acme", "acme.*", "acme.core", "1acme", "acme*", "_*"},
		domain.EcosystemGo:    {"example.com/acme"},
		domain.Ecosystem("x"): {"acme"},
	} {
		for _, raw := range patterns {
			if p, err := Parse(eco, raw); err == nil {
				t.Errorf("%s: %q accepted as %q", eco, raw, p)
			}
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"@acme", "@acme/*", "acme-*", "Acme.Utils", "a_*", "*", "@a/b*"} {
		f.Add(s, "acme-utils")
	}
	f.Fuzz(func(t *testing.T, raw, name string) {
		for _, eco := range []domain.Ecosystem{npm, pypi, cargo} {
			p, err := Parse(eco, raw)
			if err != nil {
				continue
			}
			again, err := Parse(eco, p.String())
			if err != nil || again != p {
				t.Fatalf("%s: %q gives %q, which parses to %q, %v", eco, raw, p, again, err)
			}
			if p.Match(name) != p.Match(Normalize(eco, name)) {
				t.Fatalf("%s: %q treats %q unlike its normalized form", eco, raw, name)
			}
			// No pattern covers unrelated names of one character.
			if p.prefix && (p.Match("a") || p.Match("z")) {
				t.Fatalf("%s: %q is too broad", eco, raw)
			}
		}
	})
}
