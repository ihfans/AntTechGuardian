// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"strings"
	"testing"
	"time"
)

func TestNormalizePublisherRating(t *testing.T) {
	tests := []struct {
		id, specific, want string
		note               bool
	}{
		{"GHSA-2222-2222-2222", `{"severity":"MODERATE"}`, "MODERATE", false},
		{"GHSA-2222-2222-2222", `{"severity":"new word"}`, "new word", false},
		{"GHSA-2222-2222-2222", `{"cwe_ids":[]}`, "", false},
		{"GHSA-2222-2222-2222", `{"severity":null}`, "", false},
		{"GHSA-2222-2222-2222", `{"severity":7}`, "", true},
		{"GHSA-2222-2222-2222", `{"severity":"` + strings.Repeat("x", 64) + `"}`, strings.Repeat("x", 64), false},
		{"GHSA-2222-2222-2222", `{"severity":"` + strings.Repeat("x", 65) + `"}`, "", true},
		// Other databases use the field with a meaning of their own.
		{"PYSEC-2026-1", `{"severity":"LOW"}`, "", false},
	}
	for _, tt := range tests {
		data := `{"id":"` + tt.id + `","modified":"2026-01-01T00:00:00Z","database_specific":` + tt.specific + `}`
		n, err := Normalize([]byte(data), Provenance{FetchedAt: time.Now()})
		if err != nil {
			t.Fatalf("%s: %v", data, err)
		}
		if n.Advisory.PublisherRating != tt.want || (len(n.Notes) > 0) != tt.note {
			t.Errorf("%s: rating %q notes %v, want %q", data, n.Advisory.PublisherRating, n.Notes, tt.want)
		}
		if len(n.Advisory.Severity) != 0 {
			t.Errorf("%s: a rating became a severity entry: %+v", data, n.Advisory.Severity)
		}
	}
}
