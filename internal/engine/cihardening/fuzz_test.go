// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

// FuzzCheck: whatever the adapter accepts can be judged, every place exists
// in the file, and the result does not depend on chance.
func FuzzCheck(f *testing.F) {
	seeds, err := filepath.Glob("testdata/*/*.yml")
	if err != nil || len(seeds) == 0 {
		f.Fatalf("no seeds: %v", err)
	}
	for _, p := range seeds {
		data, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data, filepath.Base(p) == "action.yml")
	}
	f.Fuzz(func(t *testing.T, data []byte, action bool) {
		name := testFile
		if action {
			name = "action.yml"
		}
		fsys := fstest.MapFS{name: {Data: data}}
		res, err := githubactions.Adapter{}.Parse(t.Context(), fsys, name)
		file, readErr := githubactions.Read(t.Context(), fsys, name)
		if (err == nil) != (readErr == nil) {
			t.Fatalf("the adapter says %v, Read says %v", err, readErr)
		}
		if err != nil {
			return
		}
		in := Input{Files: []*githubactions.File{file}}
		for _, k := range res.Graph.Keys() {
			p, _ := res.Graph.Package(k)
			in.Packages = append(in.Packages, *p)
		}
		first, err := Check(in, testNow)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Count(string(data), "\n") + strings.Count(string(data), "\r") + 1
		inFile := func(l domain.Location) {
			if l.Path != name || l.Line < 1 || l.Line > lines {
				t.Fatalf("location %+v in a file of %d lines", l, lines)
			}
		}
		for _, x := range first.Findings {
			for _, e := range x.Evidence {
				inFile(*e.Location)
			}
		}
		for _, g := range first.Gaps {
			for _, l := range g.Locations {
				inFile(l)
			}
		}
		second, err := Check(in, testNow)
		if err != nil || !slices.Equal(summary(first, true), summary(second, true)) {
			t.Fatalf("two runs differ: %v", err)
		}
	})
}

// FuzzExpression: splitting a text into expressions loses nothing, and no
// expression can exhaust the stack or panic.
func FuzzExpression(f *testing.F) {
	for _, s := range []string{
		"echo ${{ github.event.issue.title }}", "${{ a['b'] || c.*.d }}${{", "${{ 'it''s }}' }} x", "${{ format('{0}', a[b.c]) }}", "${{ !(a == 1) && b }}",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, p := range split(s) {
			if p.offset < 0 || p.offset > len(s) {
				t.Fatalf("offset %d of %d", p.offset, len(s))
			}
			if p.expr != nil {
				sc := scope{event: "issues"}
				sc.eval(p.expr)
				for _, fl := range sc.flows(p.expr) {
					setBy(fl)
				}
			}
		}
		c := parseCondition(s)
		c.eval(scope{})
		c.guards(scope{})
		executes(s, ".", ".", nil)
	})
}
