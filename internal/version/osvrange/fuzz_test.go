// SPDX-License-Identifier: AGPL-3.0-or-later

package osvrange

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// parseEvents reads a compact event list such as "i:0,f:1.2.3,l:*,a:2.0"
// (introduced, fixed, limit, last_affected). Unknown prefixes become empty
// events, which the evaluator must reject without panicking.
func parseEvents(spec string) []domain.RangeEvent {
	var out []domain.RangeEvent
	for item := range strings.SplitSeq(spec, ",") {
		k, v, _ := strings.Cut(item, ":")
		switch k {
		case "i":
			out = append(out, domain.RangeEvent{Introduced: v})
		case "f":
			out = append(out, domain.RangeEvent{Fixed: v})
		case "a":
			out = append(out, domain.RangeEvent{LastAffected: v})
		case "l":
			out = append(out, domain.RangeEvent{Limit: v})
		default:
			out = append(out, domain.RangeEvent{})
		}
	}
	return out
}

func FuzzEvaluate(f *testing.F) {
	for _, s := range []struct{ spec, v string }{
		{"i:0", "1.0.0"},
		{"i:0,f:1.0.2", "1.0.1"},
		{"i:1.0.0,f:1.0.2,i:3.0.0,f:3.2.5", "3.1.0"},
		{"i:0,a:2.1.214", "2.1.214"},
		{"i:1.0.0,l:2.0.0,l:*", "2.5.0"},
		{"f:2.0.0,i:2.0.0,i:0,f:3.0.0", "2.0.0"},
		{"i:1.0.0+a,f:1.0.0+b", "1.0.0"},
		{"i:2.0.0-alpha,f:5.7.2", "v4.0.0"},
		{"i:1.21.0-0,f:1.21.4", "go1.21rc2"},
		{"i:0,f:0.3.7", "0.0.0-20210226181244-39e0b9a8e88d"},
		{"i:0,f:1.0.post1,a:x", "1.0"},
		{"i:0,f:46.0.1", "v45.0.7"},
		{"i:5,a:41", "refs/tags/v41.0.2"},
		{"i:0,f:17.06.0-ce", "17.6.0-rc1"},
		{"i:19.03.0,f:19.03.1", "v17.12.0-ce-rc1.0.20200309214505-aa6a9891b09c"},
		{"i:13.0,a:14.2,i:15.01.0", "14.2.3"},
		{"i:0,a:19.0.2,a:25.0.1", "20.0.0"},
		{"i:0.9.1.3,f:1.0.0-rc.7", "0.9.1"},
		{"i:9.6.0b1,f:11.0.6+security-01", "9.6.0"},
		{"i:0,a:2.5.0-NA,a:2.7.1-NA", "2.7.1+cu126"},
		{"i:0,f:7.2.0-12.1,i:8.0.0,f:8.3.0-11.1", "8.4.0"},
		{"i:0,a:2.6.0", "2.6.0+cu124"},
		{"i:0,a:2.6.0,f:2.6.0+cu118", "2.6.0+cu124"},
		{"", ""},
	} {
		f.Add(s.spec, s.v, uint64(1))
	}
	ecosystems := []domain.Ecosystem{domain.EcosystemNPM, domain.EcosystemGo, domain.EcosystemPyPI, domain.EcosystemCratesIO, domain.EcosystemGitHubActions, "Debian:12"}
	f.Fuzz(func(t *testing.T, spec, v string, seed uint64) {
		events := parseEvents(spec)
		shuffled := slices.Clone(events)
		rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)).Shuffle(len(shuffled), func(i, j int) {
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
		})
		reversed := slices.Clone(events)
		slices.Reverse(reversed)
		for _, eco := range ecosystems {
			for _, typ := range []domain.RangeType{domain.RangeSemver, domain.RangeEcosystem} {
				base := Evaluate(entry(eco, domain.Range{Type: typ, Events: events}), v)
				checkInvariants(t, base)
				for _, perm := range [][]domain.RangeEvent{shuffled, reversed} {
					got := Evaluate(entry(eco, domain.Range{Type: typ, Events: perm}), v)
					if got.Status != base.Status || got.Reason != base.Reason {
						t.Fatalf("%s %s %q on %q: order changed result %s/%s to %s/%s",
							eco, typ, spec, v, base.Status, base.Reason, got.Status, got.Reason)
					}
				}
			}
		}
		// A GIT range next to a range of releases never changes the verdict,
		// and alone it is never decided.
		git := domain.Range{Type: domain.RangeGit, Repo: "https://example.invalid/r", Events: []domain.RangeEvent{{Introduced: "0"}}}
		for _, eco := range ecosystems {
			release := domain.Range{Type: domain.RangeEcosystem, Events: events}
			alone, both := Evaluate(entry(eco, release), v), Evaluate(entry(eco, git, release), v)
			checkInvariants(t, both)
			if both.Status != alone.Status || (both.Status == NotAffected) != (len(both.SetAside) == 1) {
				t.Fatalf("%s %q on %q: %s became %s next to a git range, set aside %v", eco, spec, v, alone.Status, both.Status, both.SetAside)
			}
			if r := Evaluate(entry(eco, git), v); r.Status != NotEvaluable {
				t.Fatalf("%s: a git range alone gave %s", eco, r.Status)
			}
		}
		// A version listed in the versions list is always affected.
		af := entry(domain.EcosystemNPM, domain.Range{Type: domain.RangeSemver, Events: events})
		af.Versions = []string{v}
		if r := Evaluate(af, v); r.Status != Affected || r.Reason != ReasonListed {
			t.Fatalf("listed version %q: %s/%s", v, r.Status, r.Reason)
		}
	})
}

func checkInvariants(t *testing.T, r Result) {
	t.Helper()
	switch r.Status {
	case Affected:
		if r.Reason != ReasonInRange || r.Range < 0 {
			t.Fatalf("affected result %+v", r)
		}
	case NotAffected:
		if r.Reason != ReasonOutsideRanges || len(r.Unevaluated) != 0 || r.Err() != nil {
			t.Fatalf("not-affected result %+v", r)
		}
	case NotEvaluable:
		if r.Err() == nil {
			t.Fatalf("not-evaluable result without error %+v", r)
		}
	default:
		t.Fatalf("unknown status %d", r.Status)
	}
}

// FuzzApplyUpperBound: a bound can only turn "affected" into "not affected",
// and only for a version that is not below it.
func FuzzApplyUpperBound(f *testing.F) {
	for _, s := range []struct{ events, bound, v string }{
		{"i:0", "< 3.0.0", "3.0.0"},
		{"i:2.26.11", "< 3.0.0", "v4.39.7"},
		{"i:0", "<= 1.2.3", "1.2.4"},
		{"i:0", "< 41", "v41"},
		{"i:0", "< 0.0.0-20260407035653-2f416e5253f1", "v0.0.0-20260508035653-2f416e5253f1"},
		{"i:1.0", "< 0.54.0a1", "0.54.0"},
		{"i:3", "<2", "2.5"},
		{"i:0,f:2", "< 1", "1.5"},
		{"i:0", "< 1, < 2", "3"},
	} {
		f.Add(s.events, s.bound, s.v)
	}
	ecosystems := []domain.Ecosystem{domain.EcosystemNPM, domain.EcosystemGo, domain.EcosystemPyPI, domain.EcosystemCratesIO, domain.EcosystemGitHubActions, "Debian:12"}
	f.Fuzz(func(t *testing.T, spec, bound, v string) {
		for _, eco := range ecosystems {
			for _, typ := range []domain.RangeType{domain.RangeSemver, domain.RangeEcosystem} {
				af := entry(eco, domain.Range{Type: typ, Events: parseEvents(spec)})
				af.LastKnownAffected = bound
				before := Evaluate(af, v)
				closed, i, ok := ApplyUpperBound(af)
				after := Evaluate(closed, v)
				checkInvariants(t, after)
				if ok != (i >= 0) {
					t.Fatalf("index %d with ok=%v", i, ok)
				}
				if after.Status == before.Status {
					continue
				}
				upper := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(bound), "<"))
				below := Evaluate(entry(eco, domain.Range{Type: typ, Events: []domain.RangeEvent{{Introduced: "0"}, {Fixed: upper}}}), v)
				if !ok || before.Status != Affected || after.Status != NotAffected || below.Status != NotAffected {
					t.Fatalf("%s %s %q bound %q on %q: %s became %s", eco, typ, spec, bound, v, before.Status, after.Status)
				}
			}
		}
	})
}
