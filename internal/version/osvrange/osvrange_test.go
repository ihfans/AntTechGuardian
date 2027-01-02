// SPDX-License-Identifier: AGPL-3.0-or-later

package osvrange

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func intro(v string) domain.RangeEvent { return domain.RangeEvent{Introduced: v} }
func fixed(v string) domain.RangeEvent { return domain.RangeEvent{Fixed: v} }
func last(v string) domain.RangeEvent  { return domain.RangeEvent{LastAffected: v} }
func limit(v string) domain.RangeEvent { return domain.RangeEvent{Limit: v} }

func rng(t domain.RangeType, events ...domain.RangeEvent) domain.Range {
	r := domain.Range{Type: t, Events: events}
	if t == domain.RangeGit {
		r.Repo = "https://example.invalid/repo"
	}
	return r
}

func entry(eco domain.Ecosystem, ranges ...domain.Range) domain.Affected {
	return domain.Affected{Ecosystem: eco, Name: "pkg", Ranges: ranges}
}

type check struct {
	version string
	want    Status
}

func expect(t *testing.T, af domain.Affected, checks ...check) {
	t.Helper()
	for _, c := range checks {
		got := Evaluate(af, c.version)
		if got.Status != c.want {
			t.Errorf("%s %q: got %s (%s, err %v), want %s", af.Ecosystem, c.version, got.Status, got.Reason, got.Err(), c.want)
		}
	}
}

// TestSpecExamples uses the examples of the OSV schema 1.9.3, section
// "Examples" under "affected[].ranges[]" (https://ossf.github.io/osv-schema/#examples).
func TestSpecExamples(t *testing.T) {
	t.Run("unfixed", func(t *testing.T) {
		af := entry(domain.EcosystemCratesIO, rng(domain.RangeSemver, intro("0")))
		expect(t, af, check{"0.0.0", Affected}, check{"0.0.0-alpha", Affected}, check{"99.0.0", Affected})
	})
	t.Run("fixed", func(t *testing.T) {
		af := entry(domain.EcosystemCratesIO, rng(domain.RangeSemver, intro("0"), fixed("1.0.2")))
		expect(t, af, check{"0.1.0", Affected}, check{"1.0.1", Affected}, check{"1.0.2-rc.1", Affected},
			check{"1.0.2", NotAffected}, check{"1.0.2+build", NotAffected}, check{"2.0.0", NotAffected})
	})
	t.Run("multiple ranges", func(t *testing.T) {
		af := entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("1.0.0"), fixed("1.0.2"), intro("3.0.0"), fixed("3.2.5")))
		expect(t, af, check{"0.9.9", NotAffected}, check{"1.0.0", Affected}, check{"1.0.1", Affected},
			check{"1.0.2", NotAffected}, check{"2.5.0", NotAffected}, check{"3.0.0", Affected},
			check{"3.2.4", Affected}, check{"3.2.5", NotAffected}, check{"4.0.0", NotAffected})
	})
	t.Run("last_affected", func(t *testing.T) {
		// "the vulnerability is present in all versions of the package, up
		// to and including version 2.1.214"
		af := entry(domain.EcosystemPyPI, rng(domain.RangeEcosystem, intro("0"), last("2.1.214")))
		expect(t, af, check{"1.0", Affected}, check{"2.1.214", Affected}, check{"2.1.214.post1", NotAffected},
			check{"2.1.215", NotAffected})
	})
	t.Run("fixed vs last_affected", func(t *testing.T) {
		af := entry(domain.EcosystemPyPI, rng(domain.RangeSemver, intro("0"), fixed("2.1.214")))
		expect(t, af, check{"2.1.213", Affected}, check{"2.1.214", NotAffected})
	})
	t.Run("limit", func(t *testing.T) {
		af := entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("1.0.0"), limit("2.0.0")))
		expect(t, af, check{"0.5.0", NotAffected}, check{"1.5.0", Affected}, check{"2.0.0", NotAffected}, check{"3.0.0", NotAffected})
		af = entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("1.0.0"), limit("*")))
		expect(t, af, check{"9.0.0", Affected})
		// Several limits: below any one of them is enough.
		af = entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("1.0.0"), fixed("1.5.0"), intro("3.0.0"), limit("2.0.0"), limit("4.0.0")))
		expect(t, af, check{"1.2.0", Affected}, check{"3.5.0", Affected}, check{"4.0.0", NotAffected})
	})
}

func TestVersionsList(t *testing.T) {
	af := domain.Affected{Ecosystem: domain.EcosystemPyPI, Name: "x", Versions: []string{"1.0", "2.0.post1", "v1.2-tag"}}
	expect(t, af,
		check{"1.0", Affected}, check{"1.0.0", Affected}, // PEP 440 equality
		check{"2.0.post1", Affected}, check{"2.0", NotAffected},
		check{"v1.2-tag", Affected}, // exact match of a non-PEP 440 string
		check{"3.0", NotAffected})
	if r := Evaluate(af, "1.0"); r.Reason != ReasonListed || r.Range != -1 {
		t.Errorf("listed: %+v", r)
	}

	goAf := domain.Affected{Ecosystem: domain.EcosystemGo, Name: "example.com/m", Versions: []string{"1.2.3"}}
	expect(t, goAf, check{"v1.2.3", Affected}, check{"1.2.3", Affected}, check{"v1.2.4", NotAffected})

	// A listed version wins over unevaluable ranges.
	mixed := domain.Affected{Ecosystem: domain.EcosystemPyPI, Name: "x", Versions: []string{"1.0"},
		Ranges: []domain.Range{rng(domain.RangeGit, intro("0"), fixed("abc"))}}
	expect(t, mixed, check{"1.0", Affected}, check{"1.1", NotEvaluable})
}

func TestGitHubActions(t *testing.T) {
	for _, typ := range []domain.RangeType{domain.RangeEcosystem, domain.RangeSemver} {
		expect(t, entry(domain.EcosystemGitHubActions, rng(typ, intro("0"), fixed("46.0.1"))),
			check{"v45.0.7", Affected}, check{"45.0.7", Affected}, check{"refs/tags/v45.0.7", Affected},
			check{"v46.0.1-rc.1", Affected}, check{"v46.0.1", NotAffected}, check{"v46.0.5", NotAffected},
			check{"main", NotEvaluable})
		// Short bounds are complete releases.
		expect(t, entry(domain.EcosystemGitHubActions, rng(typ, intro("5"), fixed("41"))),
			check{"v4.9.9", NotAffected}, check{"v5.0.0", Affected}, check{"v40.2.3", Affected}, check{"v41.0.0", NotAffected}, check{"v41.0.3", NotAffected})
		// "up to 3" may mean 3.0.0 or every 3.x.y.
		expect(t, entry(domain.EcosystemGitHubActions, rng(typ, intro("0"), last("3"))),
			check{"v2.9.0", Affected}, check{"v3.0.0", Affected}, check{"v3.0.1", NotEvaluable}, check{"v4.0.0", NotAffected})
	}

	af := domain.Affected{Ecosystem: domain.EcosystemGitHubActions, Name: "x/y", Versions: []string{"1", "v2.0.1"}}
	expect(t, af, check{"v1.0.0", Affected}, check{"v1.3.0", NotEvaluable}, check{"v2.0.1", Affected}, check{"2.0.1", Affected},
		check{"v2.0.2", NotAffected})
	if r := Evaluate(af, "v1.3.0"); r.Reason != ReasonAmbiguousVersion || !strings.Contains(r.Err().Error(), "versions: ambiguous-version") {
		t.Errorf("short listed version: %+v", r)
	}

	// A git range next to the version range does not decide.
	git := entry(domain.EcosystemGitHubActions, rng(domain.RangeEcosystem, intro("0"), fixed("1.14.3")), rng(domain.RangeGit, intro("0"), fixed("abc")))
	expect(t, git, check{"v1.14.2", Affected}, check{"v1.14.3", NotAffected})

	// Series are a matter of GitHub Actions only.
	npm := domain.Affected{Ecosystem: domain.EcosystemNPM, Name: "x", Versions: []string{"1"}}
	expect(t, npm, check{"1.3.0", NotAffected})
}

func TestUnsortedEvents(t *testing.T) {
	sorted := entry(domain.EcosystemCratesIO, rng(domain.RangeSemver, intro("0.6.3"), fixed("0.6.14"), intro("1.0.0"), fixed("1.6.1")))
	unsorted := entry(domain.EcosystemCratesIO, rng(domain.RangeSemver, fixed("1.6.1"), intro("0.6.3"), intro("1.0.0"), fixed("0.6.14")))
	for _, v := range []string{"0.6.2", "0.6.3", "0.6.13", "0.6.14", "0.9.0", "1.0.0", "1.6.0", "1.6.1", "2.0.0"} {
		if a, b := Evaluate(sorted, v).Status, Evaluate(unsorted, v).Status; a != b {
			t.Errorf("%s: sorted %s, unsorted %s", v, a, b)
		}
	}
	expect(t, unsorted, check{"0.6.13", Affected}, check{"0.9.0", NotAffected}, check{"1.6.0", Affected})
}

func TestTies(t *testing.T) {
	// Adjacent intervals [0, 2.0.0) and [2.0.0, 3.0.0) written with an
	// introduced and a fixed event at the same version: 2.x is affected
	// whatever the order of the events.
	a := entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("0"), fixed("2.0.0"), intro("2.0.0"), fixed("3.0.0")))
	b := entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("0"), intro("2.0.0"), fixed("2.0.0"), fixed("3.0.0")))
	for _, af := range []domain.Affected{a, b} {
		expect(t, af, check{"1.0.0", Affected}, check{"2.0.0", Affected}, check{"2.5.0", Affected}, check{"3.0.0", NotAffected})
	}
	// Equal precedence with different spellings (build metadata) sorts as
	// equal.
	c := entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("1.0.0+a"), fixed("1.0.0+b")))
	expect(t, c, check{"1.0.0", Affected}, check{"0.9.0", NotAffected})
}

func TestNotEvaluable(t *testing.T) {
	tests := []struct {
		name   string
		af     domain.Affected
		v      string
		reason Reason
	}{
		{"git range", entry(domain.EcosystemPyPI, rng(domain.RangeGit, intro("0"), fixed("74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"))), "1.0", ReasonGitRange},
		{"no comparator", entry("Debian:12", rng(domain.RangeEcosystem, intro("0"), fixed("1.2-3"))), "1.0-1", ReasonNoComparator},
		{"unknown ecosystem", entry("Unknown", rng(domain.RangeEcosystem, intro("0"))), "1.0", ReasonNoComparator},
		{"invalid queried semver", entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("0"), fixed("1.0.0"))), "1.0", ReasonInvalidVersion},
		{"v prefix outside Go", entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("0"), fixed("1.0.0"))), "v0.5.0", ReasonInvalidVersion},
		{"invalid queried PEP 440", entry(domain.EcosystemPyPI, rng(domain.RangeEcosystem, intro("0"), fixed("1.0"))), "not-a-version", ReasonInvalidVersion},
		{"invalid event", entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("0"), fixed("1.0.0.1.2"))), "0.5.0", ReasonInvalidEvent},
		{"invalid limit", entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("0"), limit("x"))), "0.5.0", ReasonInvalidEvent},
		{"no introduced", entry(domain.EcosystemNPM, rng(domain.RangeSemver, fixed("1.0.0"))), "0.5.0", ReasonInvalidRange},
		{"two fields", entry(domain.EcosystemNPM, domain.Range{Type: domain.RangeSemver, Events: []domain.RangeEvent{{Introduced: "0", Fixed: "1.0.0"}}}), "0.5.0", ReasonInvalidRange},
		{"empty event", entry(domain.EcosystemNPM, domain.Range{Type: domain.RangeSemver, Events: []domain.RangeEvent{intro("0"), {}}}), "0.5.0", ReasonInvalidRange},
		{"unknown type", entry(domain.EcosystemNPM, rng("SOMETHING", intro("0"))), "0.5.0", ReasonInvalidRange},
		{"no data", domain.Affected{Ecosystem: domain.EcosystemNPM, Name: "x"}, "1.0.0", ReasonNoData},
		{"two git ranges", entry(domain.EcosystemPyPI, rng(domain.RangeGit, intro("0"), fixed("abc")), rng(domain.RangeGit, intro("0"), fixed("def"))), "1.0", ReasonGitRange},
		{"unreadable range next to git", entry(domain.EcosystemPyPI,
			rng(domain.RangeEcosystem, intro("0"), fixed("not a version")), rng(domain.RangeGit, intro("0"), fixed("abc"))), "9.0", ReasonInvalidEvent},
		{"unknown range type next to git", entry(domain.EcosystemPyPI,
			rng("SOMETHING", intro("0"), fixed("1.0")), rng(domain.RangeGit, intro("0"), fixed("abc"))), "9.0", ReasonInvalidRange},
		{"no comparator next to git", entry("Debian:12",
			rng(domain.RangeEcosystem, intro("0"), fixed("1.0")), rng(domain.RangeGit, intro("0"), fixed("abc"))), "9.0", ReasonNoComparator},
		{"one of two release ranges unreadable, git", entry(domain.EcosystemPyPI,
			rng(domain.RangeEcosystem, intro("0"), fixed("1.0")), rng(domain.RangeEcosystem, intro("2.0"), fixed("?")),
			rng(domain.RangeGit, intro("0"), fixed("abc"))), "9.0", ReasonInvalidEvent},
		{"one of two release ranges unreadable", entry(domain.EcosystemPyPI,
			rng(domain.RangeEcosystem, intro("0"), fixed("1.0")), rng(domain.RangeEcosystem, intro("2.0"), fixed("?"))), "9.0", ReasonInvalidEvent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Evaluate(tt.af, tt.v)
			if r.Status != NotEvaluable || r.Reason != tt.reason {
				t.Fatalf("got %s/%s, want not-evaluable/%s", r.Status, r.Reason, tt.reason)
			}
			if r.Err() == nil {
				t.Error("Err() is nil for a not-evaluable result")
			}
			if len(r.SetAside) != 0 {
				t.Errorf("set aside %v, although nothing decided", r.SetAside)
			}
		})
	}

	// A short listed version leaves the entry open, git range or not.
	short := entry(domain.EcosystemGitHubActions, rng(domain.RangeEcosystem, intro("0"), fixed("1.0.0")), rng(domain.RangeGit, intro("0"), fixed("abc")))
	short.Versions = []string{"1"}
	if r := Evaluate(short, "v1.3.0"); r.Status != NotEvaluable || len(r.SetAside) != 0 {
		t.Errorf("ambiguous listed version: %+v", r)
	}
}

// TestGitRangeSetAside: ranges of releases decide an entry that also has GIT
// ranges, and the result names the ranges that were left out.
func TestGitRangeSetAside(t *testing.T) {
	git := rng(domain.RangeGit, intro("0"), fixed("abc"))
	first := rng(domain.RangeEcosystem, intro("0"), fixed("1.0"))
	second := rng(domain.RangeEcosystem, intro("2.0"), fixed("2.5"))
	af := entry(domain.EcosystemPyPI, git, first, git, second)
	expect(t, af, check{"0.9", Affected}, check{"1.0", NotAffected}, check{"2.0", Affected}, check{"2.5", NotAffected})
	r := Evaluate(af, "3.0")
	if r.Status != NotAffected || r.Reason != ReasonOutsideRanges || len(r.Unevaluated) != 0 || !slices.Equal(r.SetAside, []int{0, 2}) {
		t.Errorf("got %+v", r)
	}
	if r := Evaluate(entry(domain.EcosystemPyPI, first), "3.0"); r.Status != NotAffected || len(r.SetAside) != 0 {
		t.Errorf("without a git range: %+v", r)
	}
	expect(t, entry(domain.EcosystemNPM, rng(domain.RangeSemver, intro("0"), fixed("1.0.0")), git), check{"0.9.0", Affected}, check{"1.0.0", NotAffected})
}

func TestAffectedDespiteIssues(t *testing.T) {
	af := entry(domain.EcosystemPyPI, rng(domain.RangeGit, intro("0"), fixed("abc")), rng(domain.RangeEcosystem, intro("2.3.0"), fixed("2.31.0")))
	r := Evaluate(af, "2.30.0")
	if r.Status != Affected || r.Reason != ReasonInRange || r.Range != 1 || len(r.Unevaluated) != 1 || r.Unevaluated[0].Range != 0 {
		t.Fatalf("got %+v", r)
	}
	if r.Err() != nil {
		t.Errorf("Err() = %v for an affected result", r.Err())
	}
}

func TestSemverRangeOtherEcosystem(t *testing.T) {
	// SEMVER ranges need no ecosystem comparator.
	af := entry("Debian:12", rng(domain.RangeSemver, intro("1.0.0"), fixed("1.2.0")))
	expect(t, af, check{"1.1.0", Affected}, check{"1.2.0", NotAffected})
}

func TestGoVersions(t *testing.T) {
	mod := entry(domain.EcosystemGo, rng(domain.RangeSemver, intro("0"), fixed("1.4.0")))
	expect(t, mod,
		check{"v1.3.9", Affected}, check{"1.3.9", Affected},
		check{"v1.4.0-0.20230101000000-abcdefabcdef", Affected}, // pseudo-version before v1.4.0
		check{"v1.3.10-0.20230101000000-abcdefabcdef", Affected},
		check{"v1.4.0", NotAffected}, check{"v1.4.1-0.20230101000000-abcdefabcdef", NotAffected},
		check{"v1.4", NotEvaluable}) // not a module version
	incompat := entry(domain.EcosystemGo, rng(domain.RangeSemver, intro("2.0.0"), fixed("2.5.0")))
	expect(t, incompat, check{"v2.1.0+incompatible", Affected}, check{"v2.5.0+incompatible", NotAffected})

	std := domain.Affected{Ecosystem: domain.EcosystemGo, Name: GoStdlib, Ranges: []domain.Range{
		rng(domain.RangeSemver, intro("0"), fixed("1.20.11"), intro("1.21.0-0"), fixed("1.21.4")),
	}}
	expect(t, std, check{"go1.20.10", Affected}, check{"1.20.10", Affected}, check{"go1.20.11", NotAffected},
		check{"go1.21rc2", Affected}, check{"go1.21.0", Affected}, check{"go1.21.4", NotAffected},
		check{"go1.22.0", NotAffected}, check{"go1.21", Affected})
}

// osvRecord is the subset of the OSV schema needed by the fixture tests.
type osvRecord struct {
	ID       string `json:"id"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
			PURL      string `json:"purl"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Repo   string `json:"repo"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
				Limit        string `json:"limit"`
			} `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
}

func loadRecord(t *testing.T, id string) []domain.Affected {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "osv", id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec osvRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.ID != id {
		t.Fatalf("fixture id %q, want %q", rec.ID, id)
	}
	var out []domain.Affected
	for _, a := range rec.Affected {
		af := domain.Affected{Ecosystem: domain.Ecosystem(a.Package.Ecosystem), Name: a.Package.Name, PURL: a.Package.PURL, Versions: a.Versions}
		for _, r := range a.Ranges {
			dr := domain.Range{Type: domain.RangeType(r.Type), Repo: r.Repo}
			for _, e := range r.Events {
				dr.Events = append(dr.Events, domain.RangeEvent(e))
			}
			af.Ranges = append(af.Ranges, dr)
		}
		if err := af.Validate(); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		out = append(out, af)
	}
	return out
}

// combine applies the schema's IsVulnerable loop over all affected entries
// of a record for one package, keeping uncertainty: any affected entry
// decides, otherwise any not evaluable entry makes the record not
// evaluable.
func combine(entries []domain.Affected, name, v string) Status {
	st := NotAffected
	for _, af := range entries {
		if af.Name != name {
			continue
		}
		switch Evaluate(af, v).Status {
		case Affected:
			return Affected
		case NotEvaluable:
			st = NotEvaluable
		}
	}
	return st
}

func TestRealRecords(t *testing.T) {
	tests := []struct {
		id, pkg string
		checks  []check
	}{
		// "Out-of-bounds read in golang.org/x/text/language", fixed in
		// v0.3.7.
		{"GO-2021-0113", "golang.org/x/text", []check{
			{"v0.3.6", Affected}, {"v0.3.0", Affected}, {"v0.0.0-20210226181244-39e0b9a8e88d", Affected},
			{"v0.3.7", NotAffected}, {"v0.3.8", NotAffected}, {"v0.14.0", NotAffected},
		}},
		// path/filepath on Windows: fixed in Go 1.20.11 and 1.21.4; the
		// second entry covers the follow-up fix in 1.20.12 and 1.21.5.
		{"GO-2023-2185", GoStdlib, []check{
			{"go1.20.10", Affected}, {"go1.19.13", Affected}, {"go1.21.0", Affected}, {"go1.21.3", Affected},
			{"go1.21rc2", Affected}, {"go1.20.11", Affected}, {"go1.21.4", Affected},
			{"go1.20.12", NotAffected}, {"go1.21.5", NotAffected}, {"go1.22.0", NotAffected},
		}},
		// "Versions of the package semver before 7.5.2 on the 7.x branch,
		// before 6.3.1 on the 6.x branch, and all other versions before
		// 5.7.2 are vulnerable".
		{"GHSA-c2qf-rxjj-qqgw", "semver", []check{
			{"7.5.1", Affected}, {"7.0.0", Affected}, {"6.3.0", Affected}, {"5.7.1", Affected}, {"4.3.6", Affected},
			{"7.5.2", NotAffected}, {"7.6.0", NotAffected}, {"6.3.1", NotAffected}, {"5.7.2", NotAffected},
			{"1.0.0", NotAffected}, // before the first introduced (2.0.0-alpha)
		}},
		// Bounds that are not versions of the ecosystem. "found in PyTorch
		// 2.6.0".
		{"PYSEC-2025-196", "torch", []check{
			{"2.5.1", Affected}, {"2.6.0", Affected}, {"2.6.0+cu124", Affected}, {"2.7.1", NotAffected}, {"2.11.0", NotAffected},
		}},
		// "found in PyTorch 2.6.0", with that release as the last affected.
		{"GHSA-f4hp-rmr7-r7v8", "torch", []check{
			{"2.5.1+cu121", Affected}, {"2.6.0", Affected}, {"2.6.0+cu124", Affected}, {"2.6.0+cpu", Affected},
			{"2.7.1", NotAffected}, {"2.7.1+cu126", NotAffected},
		}},
		// "found in PyTorch 2.6.0+cu124".
		{"PYSEC-2025-189", "torch", []check{
			{"2.5.1", Affected}, {"2.6.0", NotEvaluable}, {"2.6.0+cu124", NotEvaluable}, {"2.7.1", NotAffected},
		}},
		// "version 2.9.0 has a vulnerability", "upgrade to version 2.9.1".
		{"PYSEC-2024-264", "apache-airflow", []check{
			{"2.9.0rc3", Affected}, {"2.9.0", Affected}, {"2.9.1", NotAffected}, {"3.0.0", NotAffected},
		}},
		// Fixed in versions of Ubuntu packages and in 1.1.0.
		{"GHSA-rp8m-h266-53jh", "python-apt", []check{
			{"0.7.8", Affected}, {"0.9.3.4", Affected}, {"1.0.0", Affected}, {"1.6.4", Affected}, {"1.8.0", Affected},
			{"0.8.3", NotEvaluable}, {"1.1.0", NotEvaluable}, {"1.9.0", NotEvaluable}, {"2.4.0", NotEvaluable},
		}},
		{"GHSA-p845-629j-rcj6", "github.com/QuantumNous/new-api", []check{
			{"v0.9.0", NotAffected}, {"v0.9.1", NotEvaluable}, {"v0.9.2", Affected}, {"v1.0.0-rc.6", Affected}, {"v1.0.0-rc.7", NotAffected},
		}},
		{"GHSA-92cp-5422-2mw7", "github.com/redis/go-redis/v9", []check{
			{"v9.5.0", NotAffected}, {"v9.5.4", Affected}, {"v9.5.5", NotAffected}, {"v9.6.0-beta.1", NotEvaluable},
			{"v9.6.0", Affected}, {"v9.6.2", Affected}, {"v9.6.3", NotAffected}, {"v9.7.2", Affected}, {"v9.8.0", NotAffected},
		}},
		// requests: Proxy-Authorization leak, introduced in 2.3.0, fixed
		// in 2.31.0.
		{"GHSA-j8r2-6x86-q33q", "requests", []check{
			{"2.30.0", Affected}, {"2.30", Affected}, {"2.3.0", Affected}, {"2.28.2", Affected},
			{"2.31.0", NotAffected}, {"2.32.3", NotAffected}, {"2.2.1", NotAffected},
		}},
		// Same vulnerability from the PyPA database: the entry also has a
		// GIT range, and the range of releases decides.
		{"PYSEC-2023-74", "requests", []check{
			{"2.30.0", Affected}, {"2.3.0", Affected},
			{"2.31.0", NotAffected}, {"2.2.1", NotAffected},
		}},
		// smallvec insert_many: "corrected in smallvec 0.6.14 and 1.6.1".
		{"RUSTSEC-2021-0003", "smallvec", []check{
			{"0.6.13", Affected}, {"0.6.3", Affected}, {"1.0.0", Affected}, {"1.6.0", Affected},
			{"0.6.14", NotAffected}, {"1.6.1", NotAffected}, {"0.6.2", NotAffected}, {"1.13.2", NotAffected},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			entries := loadRecord(t, tt.id)
			for _, c := range tt.checks {
				if got := combine(entries, tt.pkg, c.version); got != c.want {
					t.Errorf("%s %q: got %s, want %s", tt.pkg, c.version, got, c.want)
				}
			}
		})
	}
}

func TestStatusString(t *testing.T) {
	for s, want := range map[Status]string{NotEvaluable: "not-evaluable", NotAffected: "not-affected", Affected: "affected", Status(7): "Status(7)"} {
		if s.String() != want {
			t.Errorf("%d: %q", int(s), s.String())
		}
	}
	var zero Result
	if zero.Status != NotEvaluable {
		t.Error("zero Result must not read as evaluated")
	}
}
