// SPDX-License-Identifier: AGPL-3.0-or-later

package regression

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
)

// Summary counts the outcomes of a run over the corpus.
type Summary struct {
	Cases   int `json:"cases"`
	Records int `json:"records"`
	// Ecosystems has the counts of vulnerabilities by directory of the
	// corpus, Rules those of rules by rule.
	Ecosystems map[string]*EcosystemSummary `json:"ecosystems"`
	Rules      map[string]Counts            `json:"rules"`
	// Differences are all differences, also the known ones.
	Differences []CaseDifference `json:"differences"`
	// Unexplained counts those that are not known divergences.
	Unexplained int `json:"unexplained"`
}

// EcosystemSummary are the counts of one ecosystem.
type EcosystemSummary struct {
	Cases           int    `json:"cases"`
	Vulnerabilities Counts `json:"vulnerabilities"`
	// WrongExit counts cases whose exit code or reasons differ.
	WrongExit int `json:"wrong_exit"`
	// NotChecked counts labelled packages whose version the files do not
	// tell, so that a scan can only name their advisories.
	NotChecked int `json:"not_checked"`
}

// CaseDifference is a [Difference] with its case and, if it is a known
// divergence, the reason.
type CaseDifference struct {
	Case string `json:"case"`
	Difference
	Reason string `json:"reason,omitempty"`
}

// NewSummary returns an empty summary for a corpus.
func NewSummary(c *Corpus) *Summary {
	return &Summary{
		Records: len(c.Records), Differences: []CaseDifference{},
		Ecosystems: map[string]*EcosystemSummary{}, Rules: map[string]Counts{},
	}
}

// Add adds the outcome of a case.
func (s *Summary) Add(c *Corpus, cs *Case, out *Outcome) {
	s.Cases++
	eco := s.Ecosystems[cs.Ecosystem]
	if eco == nil {
		eco = &EcosystemSummary{}
		s.Ecosystems[cs.Ecosystem] = eco
	}
	eco.Cases++
	eco.NotChecked += len(cs.NotChecked)
	eco.Vulnerabilities.Add(out.Vulnerabilities)
	for rule, n := range out.Rules {
		sum := s.Rules[rule]
		sum.Add(n)
		s.Rules[rule] = sum
	}
	for _, d := range out.Differences {
		if d.Kind == DiffExit {
			eco.WrongExit++
		}
		known := slices.IndexFunc(c.KnownDivergences, func(k Divergence) bool {
			return k.Case == cs.ID && k.Difference == d
		})
		cd := CaseDifference{Case: cs.ID, Difference: d}
		if known >= 0 {
			cd.Reason = c.KnownDivergences[known].Reason
		} else {
			s.Unexplained++
		}
		s.Differences = append(s.Differences, cd)
	}
}

// Write writes the summary as JSON to a file.
func (s *Summary) Write(name string) error {
	slices.SortStableFunc(s.Differences, func(a, b CaseDifference) int { return strings.Compare(a.Case, b.Case) })
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(name, append(data, '\n'), 0o600)
}
