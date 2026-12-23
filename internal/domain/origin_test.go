// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "testing"

// Merging the same package from two records keeps both, so that a check of
// one record cannot stand for the other one.
func TestGraphKeepsEveryOrigin(t *testing.T) {
	g := NewDependencyGraph()
	add := func(file string, line int, resolved string) {
		p, err := NewPackage("pkg:npm/a@1.0.0", "a", ScopeProd, RelationshipDirect, Location{Path: file, Line: line})
		if err != nil {
			t.Fatal(err)
		}
		p.Resolved, p.Integrity = resolved, "sha512-x"
		if _, err := g.AddPackage(p); err != nil {
			t.Fatal(err)
		}
	}
	add("package-lock.json", 3, "https://registry.npmjs.org/a/-/a-1.0.0.tgz")
	add("web/package-lock.json", 3, "https://example.invalid/a.tgz")
	add("web/package-lock.json", 3, "https://example.invalid/a.tgz") // the same record again

	p, ok := g.Package("pkg:npm/a@1.0.0")
	if !ok || len(p.Origins) != 2 {
		t.Fatalf("origins = %+v, want 2", p.Origins)
	}
	seen := map[string]string{}
	for _, o := range p.Origins {
		seen[o.Location.Path] = o.Resolved
	}
	if seen["package-lock.json"] != "https://registry.npmjs.org/a/-/a-1.0.0.tgz" || seen["web/package-lock.json"] != "https://example.invalid/a.tgz" {
		t.Errorf("origins = %+v", p.Origins)
	}
}

func TestCompareOrigins(t *testing.T) {
	base := Origin{Location: Location{Path: "a", Line: 1}, Artifacts: []Artifact{{URL: "u"}}}
	variants := []func(*Origin){
		func(o *Origin) { o.Location.Path = "b" }, func(o *Origin) { o.Location.Line = 2 },
		func(o *Origin) { o.Registry = "r" }, func(o *Origin) { o.Resolved = "r" }, func(o *Origin) { o.Integrity = "i" },
		func(o *Origin) { o.VCS = true }, func(o *Origin) { o.Bundled = true }, func(o *Origin) { o.Conditional = true },
		func(o *Origin) { o.Artifacts = []Artifact{{URL: "u", Integrity: "i"}} },
	}
	if CompareOrigins(base, base) != 0 {
		t.Error("equal origins differ")
	}
	for i, change := range variants {
		o := base
		change(&o)
		if CompareOrigins(base, o) >= 0 || CompareOrigins(o, base) <= 0 {
			t.Errorf("variant %d is not ordered after the base", i)
		}
	}
}
