// SPDX-License-Identifier: AGPL-3.0-or-later

package regression

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil"
)

func TestSummary(t *testing.T) {
	known := Difference{Kind: DiffExit, Subject: "exit", Want: "0", Got: "3"}
	c := &Corpus{KnownDivergences: []Divergence{{Case: "npm/b", Difference: known, Reason: "why"}}}
	s := NewSummary(c)
	counts := Counts{TruePositive: 1, Undecided: 2}
	rules := map[string]Counts{"AG-X": {FalseNegative: 1}}
	s.Add(c, &Case{ID: "npm/b", Ecosystem: "npm"}, &Outcome{Vulnerabilities: counts, Rules: rules, Differences: []Difference{known}})
	s.Add(c, &Case{ID: "npm/a", Ecosystem: "npm", NotChecked: []NotChecked{{}}},
		&Outcome{Vulnerabilities: counts, Rules: rules, Differences: []Difference{known}})

	file := filepath.Join(t.TempDir(), "summary.json")
	if err := s.Write(file); err != nil {
		t.Fatal(err)
	}
	var got Summary
	if err := json.Unmarshal(testutil.MustReadFile(t, file), &got); err != nil {
		t.Fatal(err)
	}
	npm := got.Ecosystems["npm"]
	if got.Cases != 2 || npm.Cases != 2 || npm.WrongExit != 2 || npm.NotChecked != 1 ||
		npm.Vulnerabilities != (Counts{TruePositive: 2, Undecided: 4}) || got.Rules["AG-X"].FalseNegative != 2 {
		t.Errorf("counts are wrong: %+v, npm %+v", got, npm)
	}
	// The divergence is known for one case only.
	if got.Unexplained != 1 || len(got.Differences) != 2 || got.Differences[0].Reason != "" || got.Differences[1].Reason != "why" {
		t.Errorf("differences are wrong: %+v", got)
	}
}
