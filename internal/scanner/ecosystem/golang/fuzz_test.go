// SPDX-License-Identifier: AGPL-3.0-or-later

package golang_test

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/golang"
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
)

// checkResult fails if a successful parse returned an invalid graph.
func checkResult(t *testing.T, res *domain.ParseResult) {
	t.Helper()
	if res == nil || res.Graph == nil {
		t.Fatal("nil result without error")
	}
	for _, k := range res.Graph.Keys() {
		p, _ := res.Graph.Package(k)
		if err := p.Validate(); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if p.Ecosystem != domain.EcosystemGo {
			t.Fatalf("%s: ecosystem %q", k, p.Ecosystem)
		}
	}
}

// FuzzParseGoMod parses arbitrary go.mod content, with and without a
// go.sum next to it. It must never panic or return an invalid graph.
func FuzzParseGoMod(f *testing.F) {
	fuzzseed.AddMatching(f, testutil.FixturesDir(f), "go.mod")
	fuzzseed.AddBytes(f,
		"module x\n",
		"module x\ngo 1.16\nrequire example.com/a v1.0.0\n",
		"module x\ngo 1.21\nrequire example.com/a v1.2\n",
		"module x\nreplace example.com/a v1.0.0 => ../a\n",
		"module x\ngo 1.21\nrequire example.com/a v1.0.0 // indirect\nexclude example.com/a v1.0.0\n",
	)
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, withSum := range []bool{false, true} {
			fsys := fstest.MapFS{"go.mod": {Data: data}}
			if withSum {
				fsys["go.sum"] = &fstest.MapFile{}
			}
			res, err := golang.Adapter{}.Parse(context.Background(), fsys, "go.mod")
			if err == nil {
				checkResult(t, res)
			}
		}
	})
}

// FuzzParseGoSum parses arbitrary go.sum content next to a legacy go.mod,
// so that go.sum entries become packages.
func FuzzParseGoSum(f *testing.F) {
	fuzzseed.AddMatching(f, testutil.FixturesDir(f), "go.sum")
	fuzzseed.AddBytes(f,
		"",
		"example.com/a v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n",
		"example.com/b v2.0.0+incompatible/go.mod h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n",
	)
	const goMod = "module example.com/x\n\ngo 1.15\n\nrequire example.com/a v1.0.0\n\nreplace example.com/r => ./r\n"
	f.Fuzz(func(t *testing.T, data []byte) {
		fsys := fstest.MapFS{"go.mod": {Data: []byte(goMod)}, "go.sum": {Data: data}}
		res, err := golang.Adapter{}.Parse(context.Background(), fsys, "go.sum")
		if err == nil {
			checkResult(t, res)
		}
	})
}
