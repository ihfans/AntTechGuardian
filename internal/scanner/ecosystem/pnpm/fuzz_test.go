// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"context"
	"path"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
)

// fuzzSeeds seeds from every pnpm lockfile of the fixture corpus and the
// lockfiles of the unit tests.
func fuzzSeeds(f *testing.F) {
	fuzzseed.AddMatching(f, testutil.FixturesDir(f), lockfileName)
	for _, s := range sameProject {
		fuzzseed.AddBytes(f, s)
	}
}

func FuzzParseLockfile(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		fsys := fstest.MapFS{lockfileName: &fstest.MapFile{Data: data}}
		res, err := Adapter{}.Parse(context.Background(), fsys, lockfileName)
		if err != nil {
			return
		}
		for i := range res.Requirements {
			if err := res.Requirements[i].Validate(); err != nil {
				t.Fatalf("invalid requirement %+v: %v", res.Requirements[i], err)
			}
		}
		g := res.Graph
		for _, k := range g.Keys() {
			p, _ := g.Package(k)
			if err := p.Validate(); err != nil {
				t.Fatalf("invalid package %s: %v", k, err)
			}
			if p.Ecosystem != domain.EcosystemNPM || len(p.Locations) == 0 || p.Locations[0].Path != lockfileName {
				t.Fatalf("package %s = %+v", k, p)
			}
			for _, d := range g.Dependencies(k) {
				if d == k {
					t.Fatalf("self edge on %s", k)
				}
			}
		}
	})
}

func FuzzWorkspaceMembers(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, m := range workspaceMembers(data) {
			if m == "" || path.IsAbs(m) || path.Clean(m) != m {
				t.Fatalf("member %q is not a clean relative path", m)
			}
		}
	})
}
