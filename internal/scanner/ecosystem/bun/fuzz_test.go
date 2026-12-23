// SPDX-License-Identifier: AGPL-3.0-or-later

package bun

import (
	"context"
	"path"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
)

// fuzzSeeds seeds from every Bun lockfile of the fixture corpus and a few
// small lockfiles.
func fuzzSeeds(f *testing.F) {
	fuzzseed.AddMatching(f, testutil.FixturesDir(f), lockfileName)
	for _, s := range []string{
		`{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "1"}}}, "packages": {"a": ["a@1.0.0", "", {}, ""]}}`,
		lock(0, `"": {}, "p/m": {"name": "m"},`, `"m": ["m@workspace:p/m", {}],`),
		lock(1, `"": {"dependencies": {"m": "1"}}, "p/m": {"name": "m", "dependencies": {"x": "1"}},`,
			`"m": ["m@1.0.0", "", {}, ""], "./m/x": ["x@1.0.0", "", {}, ""], "g": ["g@github:o/r#x", {}, "o-r-x"], "d": ["d@file:d", {}],`),
	} {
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
			if m == "" || path.Clean(m) != m {
				t.Fatalf("member %q is not a clean path", m)
			}
		}
	})
}
