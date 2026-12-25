// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import "testing"

func TestNormalizeLastKnownAffected(t *testing.T) {
	for _, tt := range []struct {
		specific, want string
		note           bool
	}{
		{`{"last_known_affected_version_range":"< 3.0.0","source":"x"}`, "< 3.0.0", false},
		{`{"last_known_affected_version_range":"<= 1.2.3"}`, "<= 1.2.3", false},
		{`{"source":"x"}`, "", false},
		{`{"other":{"last_known_affected_version_range":"< 1"}}`, "", false},
		{`null`, "", false},
		{`"text"`, "", false},
		{`["last_known_affected_version_range"]`, "", true},
		{`{"last_known_affected_version_range":3}`, "", true},
		{`{"last_known_affected_version_range":null}`, "", true},
	} {
		n, err := Normalize([]byte(`{"id":"TEST-1","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"a"},`+
			`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"database_specific":`+tt.specific+`}]}`), testProv)
		if err != nil {
			t.Fatalf("%s: %v", tt.specific, err)
		}
		if got := n.Advisory.Affected[0].LastKnownAffected; got != tt.want || (len(n.Notes) > 0) != tt.note {
			t.Errorf("%s: %q, notes %v", tt.specific, got, n.Notes)
		}
	}
}
