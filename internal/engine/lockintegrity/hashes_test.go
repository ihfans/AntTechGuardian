// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"fmt"
	"slices"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// lockWithHashes returns packages of one lockfile, of which the first
// missing ones have no hash.
func lockWithHashes(t *testing.T, file string, total, missing int) (out []domain.Package) {
	for i := range total {
		name := fmt.Sprintf("p%03d", i)
		o := domain.Origin{Resolved: "https://registry.npmjs.org/" + name + "/-/" + name + "-1.0.0.tgz", Integrity: sri, Location: domain.Location{Path: file, Line: 10 * (i + 1)}}
		if i < missing {
			o.Integrity = ""
		}
		out = append(out, pkg(t, domain.EcosystemNPM, name, "1.0.0", o))
	}
	return out
}

// TestFileWithoutHashes: a stripped hash stands out in a file that has the
// others, so it is a finding of its own; a file without most of them is one.
func TestFileWithoutHashes(t *testing.T) {
	for _, tt := range []struct {
		total, missing, findings int
		grouped                  bool
	}{
		{10, 0, 0, false},
		{10, 1, 1, false},
		{10, 5, 5, false},
		{10, 6, 1, true},
		{10, 10, 1, true},
		{1, 1, 1, false},
		{2, 2, 1, true},
	} {
		res := check(t, Input{Packages: lockWithHashes(t, "package-lock.json", tt.total, tt.missing)})
		if len(res.Findings) != tt.findings {
			t.Errorf("%d of %d missing: %d findings, want %d", tt.missing, tt.total, len(res.Findings), tt.findings)
			continue
		}
		if tt.findings == 0 {
			continue
		}
		f := res.Findings[0]
		if (f.Package == nil) != tt.grouped || f.RuleID != RuleHash || f.Risk.Level != domain.RiskMedium {
			t.Errorf("%d of %d missing: %+v", tt.missing, tt.total, f)
		}
		if tt.grouped {
			facts := f.Evidence[0].Facts
			if facts["issue"] != IssueUnhashedFile || facts["packages"] != fmt.Sprint(tt.missing) || facts["entries_examined"] != fmt.Sprint(tt.total) ||
				len(f.Evidence) != 1+min(tt.missing, maxExamples) || f.Evidence[1].Facts["package"] != "p000 1.0.0" || f.Evidence[1].Location.Line != 10 {
				t.Errorf("evidence %+v", f.Evidence)
			}
		}
	}
}

// The finding about a file keeps its identity while packages come and go,
// and does not swallow another file or another rule.
func TestFileWithoutHashesIdentity(t *testing.T) {
	small := check(t, Input{Packages: lockWithHashes(t, "package-lock.json", 3, 3)})
	packages := lockWithHashes(t, "package-lock.json", 40, 30)
	packages[0].Origins[0].Resolved = "https://example.invalid/p000/-/p000-1.0.0.tgz"
	other := lockWithHashes(t, "web/package-lock.json", 9, 1)
	for i := range other {
		packages = append(packages, pkg(t, domain.EcosystemNPM, "w"+other[i].Name, "1.0.0", other[i].Origins...))
	}
	large := check(t, Input{Packages: packages})
	slices.Reverse(packages)
	again := check(t, Input{Packages: packages})
	var hashes []domain.Finding
	for _, f := range large.Findings {
		if f.RuleID == RuleHash {
			hashes = append(hashes, f)
		}
	}
	if len(hashes) != 2 || hashes[0].ID != small.Findings[0].ID && hashes[1].ID != small.Findings[0].ID {
		t.Errorf("findings %+v, want that of %s and one of the other file", hashes, small.Findings[0].ID)
	}
	if !slices.ContainsFunc(large.Findings, func(f domain.Finding) bool { return f.RuleID == RuleHost && f.Package.Name == "p000" }) {
		t.Error("the foreign host is not reported")
	}
	if fmt.Sprint(outcome(large)) != fmt.Sprint(outcome(again)) {
		t.Error("the result depends on the order of the input")
	}
}

func TestFormerPyPIAddress(t *testing.T) {
	loc := domain.Location{Path: "requirements.txt", Line: 1}
	for url, want := range map[string][]string{
		"https://pypi.python.org/simple":       nil,
		"https://pypi.python.org/simple/":      nil,
		"http://pypi.python.org/simple":        {"003 high unencrypted_transport", "005 medium registry_not_configured"},
		"https://pypi.python.org:8443/simple":  {"005 medium registry_not_configured"},
		"https://x.pypi.python.org/simple":     {"005 medium registry_not_configured"},
		"https://pypi.python.org.evil.invalid": {"005 medium registry_not_configured"},
	} {
		in := Input{Registries: []domain.RegistryRef{{Ecosystem: domain.EcosystemPyPI, Kind: domain.RegistryIndex, URL: url, Location: loc}}}
		if got := outcome(check(t, in)); !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", url, got, want)
		}
	}
	// A project that uses another registry gets the same answer as for
	// pypi.org.
	in := Input{Registries: []domain.RegistryRef{{Ecosystem: domain.EcosystemPyPI, Kind: domain.RegistryIndex, URL: "https://pypi.python.org/simple", Location: loc}}}
	in.Allowed = configuredFor(t, domain.EcosystemPyPI, "https://pypi.example.invalid/simple")
	if got := outcome(check(t, in)); !slices.Equal(got, []string{"005 high registry_not_configured"}) {
		t.Errorf("private registry: %q", got)
	}
}
