// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
)

// TestVersionAttributionText checks that every text form of the version
// output ends with the attribution line, in every language and even with
// --quiet.
func TestVersionAttributionText(t *testing.T) {
	var cases [][]string
	for _, lang := range i18n.Supported() {
		cases = append(cases,
			[]string{"version", "--lang", lang},
			[]string{"--version", "--lang", lang},
			[]string{"version", "--quiet", "--lang", lang},
			[]string{"version", "--no-color", "--ci", "--lang", lang},
		)
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			r := exec(t, nil, args...)
			if r.code != domain.ExitOK {
				t.Fatalf("exit %d, stderr: %s", r.code, r.stderr)
			}
			want := "\n\nby:sumberdev · https://sumberdev.com\n"
			if !strings.HasSuffix(r.stdout, want) {
				t.Errorf("stdout does not end with the attribution line:\n%s", r.stdout)
			}
			if !attribution.InTerminal(r.stdout) {
				t.Errorf("attribution.InTerminal = false:\n%s", r.stdout)
			}
		})
	}
}

// TestVersionAttributionJSON checks the attribution metadata in the JSON
// form, which is independent of the interface language.
func TestVersionAttributionJSON(t *testing.T) {
	for _, lang := range i18n.Supported() {
		r := exec(t, nil, "version", "-o", "json", "--lang", lang)
		if r.code != domain.ExitOK {
			t.Fatalf("exit %d: %s", r.code, r.stderr)
		}
		var got struct {
			Version     string               `json:"version"`
			Attribution attribution.Metadata `json:"attribution"`
		}
		if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
			t.Fatalf("invalid JSON %q: %v", r.stdout, err)
		}
		if got.Version == "" {
			t.Errorf("lang %s: version missing: %s", lang, r.stdout)
		}
		if !got.Attribution.Valid() {
			t.Errorf("lang %s: attribution = %+v, want %+v", lang, got.Attribution, attribution.Meta())
		}
	}
}
