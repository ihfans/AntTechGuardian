// SPDX-License-Identifier: AGPL-3.0-or-later

package regression

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Counts are the four outcomes of a classification.
type Counts struct {
	TruePositive  int `json:"true_positive"`
	FalsePositive int `json:"false_positive"`
	FalseNegative int `json:"false_negative"`
	TrueNegative  int `json:"true_negative"`
	// Undecided counts what the scan left open and said so. It is neither
	// right nor wrong.
	Undecided int `json:"undecided"`
}

// Add adds the counts of o.
func (c *Counts) Add(o Counts) {
	c.TruePositive += o.TruePositive
	c.FalsePositive += o.FalsePositive
	c.FalseNegative += o.FalseNegative
	c.TrueNegative += o.TrueNegative
	c.Undecided += o.Undecided
}

// Kinds of a [Difference].
const (
	DiffMissing       = "missing"        // an expected finding is absent
	DiffUnexpected    = "unexpected"     // a finding that no label expects
	DiffFalsePositive = "false_positive" // a finding for a version that is not affected
	DiffDuplicate     = "duplicate"      // a second finding for one label
	DiffUndetermined  = "undetermined"   // the scan could not decide
	DiffDetail        = "detail"         // a finding with a wrong detail
	DiffPackages      = "packages"       // the inventory
	DiffNotChecked    = "not_checked"    // an open version that is not reported
	DiffExit          = "exit"           // exit code and reasons
)

// Difference is one way in which a report differs from its case.
type Difference struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Want    string `json:"want,omitempty"`
	Got     string `json:"got,omitempty"`
}

func (d Difference) String() string {
	return fmt.Sprintf("%s %s: want %q, got %q", d.Kind, d.Subject, d.Want, d.Got)
}

// Outcome is the comparison of one report with its case.
type Outcome struct {
	// Vulnerabilities counts one unit per package version and
	// vulnerability.
	Vulnerabilities Counts
	// Rules counts expected and reported findings of rules by rule. A
	// true negative is a negative case for the rule without a finding.
	Rules       map[string]Counts
	Differences []Difference
}

// report is the part of a scan report that is compared.
type report struct {
	SchemaVersion string `json:"schema_version"`
	Packages      []struct {
		Package
		Compared bool `json:"compared"`
	} `json:"packages"`
	Findings []struct {
		AdvisoryID    string   `json:"advisory_id"`
		RuleID        string   `json:"rule_id"`
		Aliases       []string `json:"aliases"`
		Package       *Package `json:"package"`
		FixedVersions []string `json:"fixed_versions"`
		Location      struct {
			Path string `json:"path"`
		} `json:"location"`
		Risk *struct {
			Level string `json:"level"`
			KEV   *struct {
				Ransomware string `json:"known_ransomware_campaign_use"`
			} `json:"kev"`
			Rating    string `json:"cvss_rating"`
			Publisher string `json:"publisher_rating"`
			Malicious bool   `json:"malicious"`
		} `json:"risk"`
		Policy *Policy `json:"policy"`
	} `json:"findings"`
	Undetermined []struct {
		AdvisoryID string   `json:"advisory_id"`
		Aliases    []string `json:"aliases"`
		Package    Package  `json:"package"`
	} `json:"undetermined"`
	NotChecked []struct {
		Name       string   `json:"name"`
		Specifier  string   `json:"specifier"`
		Advisories []string `json:"advisories"`
	} `json:"not_checked"`
	NotMatched []struct {
		Name string `json:"name"`
	} `json:"not_matched"`
	Exit struct {
		Code    int `json:"code"`
		Reasons []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"reasons"`
	} `json:"exit"`
}

// Compare compares the JSON report of a scan with a case.
func (c *Corpus) Compare(cs *Case, data []byte) (*Outcome, error) {
	var rep report
	if err := decodeJSON(data, &rep, false); err != nil {
		return nil, fmt.Errorf("%s: scan report: %w", cs.ID, err)
	}
	if !strings.HasPrefix(rep.SchemaVersion, "1.") {
		return nil, fmt.Errorf("%s: scan report has schema version %q, want 1.x", cs.ID, rep.SchemaVersion)
	}
	out := &Outcome{Rules: map[string]Counts{}}
	diff := func(kind, subject, want, got string) {
		out.Differences = append(out.Differences, Difference{kind, subject, want, got})
	}
	detail := func(subject, field, want, got string) {
		if want != got {
			diff(DiffDetail, subject+" "+field, want, got)
		}
	}

	seen := make([]bool, len(cs.Vulnerabilities))
	// find returns the label for a reported advisory.
	find := func(p Package, ids []string) int {
		return slices.IndexFunc(cs.Vulnerabilities, func(v Vulnerability) bool {
			return v.Package == p.Name && v.Version == p.Version &&
				slices.ContainsFunc(v.IDs, func(id string) bool { return slices.Contains(ids, id) })
		})
	}
	for _, u := range rep.Undetermined {
		diff(DiffUndetermined, u.Package.Name+" "+u.Package.Version+" "+u.AdvisoryID, "", "")
		if i := find(u.Package, append(u.Aliases, u.AdvisoryID)); i >= 0 && !seen[i] {
			seen[i] = true
			out.Vulnerabilities.Undecided++
		}
	}
	usedRule := make([]bool, len(cs.Rules))
	for _, f := range rep.Findings {
		if f.RuleID != "" {
			name := ""
			if f.Package != nil {
				name = f.Package.Name
			}
			subject := strings.TrimSpace(f.RuleID + " " + f.Location.Path + " " + name)
			n := out.Rules[f.RuleID]
			i := slices.IndexFunc(cs.Rules, func(r Rule) bool {
				return r.Rule == f.RuleID && r.Path == f.Location.Path && r.Package == name
			})
			switch {
			case i < 0:
				n.FalsePositive++
				diff(DiffUnexpected, subject, "", "")
			case usedRule[i]:
				diff(DiffDuplicate, subject, "", "")
			default:
				usedRule[i] = true
				n.TruePositive++
				level := ""
				if f.Risk != nil {
					level = f.Risk.Level
				}
				detail(subject, "level", cs.Rules[i].Level, level)
				detail(subject, "policy", policyText(cs.Rules[i].Policy), policyText(f.Policy))
			}
			out.Rules[f.RuleID] = n
			continue
		}
		if f.Package == nil {
			diff(DiffUnexpected, f.AdvisoryID, "", "")
			out.Vulnerabilities.FalsePositive++
			continue
		}
		subject := f.Package.Name + " " + f.Package.Version + " " + f.AdvisoryID
		i := find(*f.Package, append(f.Aliases, f.AdvisoryID))
		switch {
		case i < 0:
			out.Vulnerabilities.FalsePositive++
			diff(DiffUnexpected, subject, "", "")
			continue
		case seen[i]:
			diff(DiffDuplicate, subject, "", "")
			continue
		}
		seen[i] = true
		v := cs.Vulnerabilities[i]
		if v.Status != Affected {
			out.Vulnerabilities.FalsePositive++
			diff(DiffFalsePositive, subject, "", "")
			continue
		}
		out.Vulnerabilities.TruePositive++
		if v.FixedIn != "" && !slices.Contains(f.FixedVersions, v.FixedIn) || v.FixedIn == "" && len(f.FixedVersions) > 0 {
			detail(subject, "fixed_in", v.FixedIn, strings.Join(f.FixedVersions, ", "))
		}
		kev, rating, malicious := "", "", false
		if f.Risk != nil {
			// The labels name the most severe rating, whether it comes
			// from a vector or from the publisher.
			rating, malicious = f.Risk.Rating, f.Risk.Malicious
			if p := slices.Index(severities, f.Risk.Publisher); p >= 0 && p < slices.Index(severities, rating) {
				rating = f.Risk.Publisher
			}
			if f.Risk.KEV != nil {
				kev = "listed"
				if f.Risk.KEV.Ransomware == "Known" {
					kev = "ransomware"
				}
			}
		}
		detail(subject, "severity", v.Severity, rating)
		detail(subject, "kev", v.KEV, kev)
		detail(subject, "malicious", fmt.Sprint(v.Malicious), fmt.Sprint(malicious))
		detail(subject, "policy", policyText(v.Policy), policyText(f.Policy))
	}
	for i, v := range cs.Vulnerabilities {
		switch {
		case seen[i]:
		case v.Status == Affected:
			out.Vulnerabilities.FalseNegative++
			diff(DiffMissing, v.Package+" "+v.Version+" "+strings.Join(v.IDs, ","), "", "")
		default:
			out.Vulnerabilities.TrueNegative++
		}
	}
	for i, r := range cs.Rules {
		if usedRule[i] {
			continue
		}
		n := out.Rules[r.Rule]
		n.FalseNegative++
		out.Rules[r.Rule] = n
		diff(DiffMissing, strings.TrimSpace(r.Rule+" "+r.Path+" "+r.Package), "", "")
	}
	for _, name := range cs.Covers {
		if _, reported := out.Rules[name]; cs.Kind == Negative && strings.HasPrefix(name, "AG-") && !reported {
			out.Rules[name] = Counts{TrueNegative: 1}
		}
	}

	var want, got []string
	for _, p := range cs.Packages {
		want = append(want, p.Name+" "+p.Version)
	}
	notMatched := []string{}
	for _, p := range rep.Packages {
		got = append(got, p.Name+" "+p.Version)
		if !p.Compared && Ecosystems[cs.Ecosystem] == "" {
			notMatched = append(notMatched, p.Name)
		}
	}
	if w, g := joined(want), joined(got); w != g {
		diff(DiffPackages, "inventory", w, g)
	}
	reported := []string{}
	for _, n := range rep.NotMatched {
		reported = append(reported, n.Name)
	}
	if w, g := joined(cs.NotMatched), joined(reported); w != g {
		diff(DiffPackages, "not_matched", w, g)
	}
	if w, g := joined(cs.NotMatched), joined(notMatched); w != g {
		diff(DiffPackages, "not compared", w, g)
	}
	for _, n := range cs.NotChecked {
		var ids []string
		for _, r := range rep.NotChecked {
			if r.Name == n.Package {
				ids = append(ids, r.Advisories...)
			}
		}
		if w, g := joined(n.IDs), joined(ids); w != g {
			diff(DiffNotChecked, n.Package+" "+n.Version, w, g)
		}
	}

	reasons := []string{}
	for _, r := range rep.Exit.Reasons {
		reasons = append(reasons, strings.TrimSpace(r.Code+" "+r.Message))
	}
	if w, g := exitText(cs.ExitCode, cs.ExitReasons), exitText(rep.Exit.Code, reasons); w != g {
		diff(DiffExit, "exit", w, g)
	}
	slices.SortFunc(out.Differences, func(a, b Difference) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.Subject, b.Subject))
	})
	return out, nil
}

// Unexplained removes the known divergences of a case from diffs. It also
// returns the known divergences that did not occur: they are fixed, or
// changed, and have to be removed from corpus.json.
func (c *Corpus) Unexplained(cs *Case, diffs []Difference) (open []Difference, stale []Divergence) {
	open = slices.Clone(diffs)
	for _, k := range c.KnownDivergences {
		if k.Case != cs.ID {
			continue
		}
		if i := slices.Index(open, k.Difference); i >= 0 {
			open = slices.Delete(open, i, i+1)
		} else {
			stale = append(stale, k)
		}
	}
	return open, stale
}

func policyText(p *Policy) string {
	if p == nil {
		return ""
	}
	return p.Action + ": " + joined(p.Rules)
}

func exitText(code int, reasons []string) string {
	return fmt.Sprintf("%d: %s", code, joined(reasons))
}

// joined is a form of a list in which the order does not matter.
func joined(list []string) string {
	s := slices.Clone(list)
	slices.Sort(s)
	return strings.Join(s, "; ")
}
