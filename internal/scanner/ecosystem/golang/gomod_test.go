// SPDX-License-Identifier: AGPL-3.0-or-later

package golang_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestGoModDirectAndIndirect(t *testing.T) {
	res, err := parse(t, map[string]string{"go.mod": `module example.com/app

go 1.21

require example.com/a v1.0.0
require (
	example.com/b v0.2.0 // indirect
	example.com/c/v2 v2.1.0
)
`}, "go.mod")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"example.com/a@v1.0.0 direct *",
		"example.com/b@v0.2.0 transitive",
		"example.com/c/v2@v2.1.0 direct *",
	}
	if got := summary(t, res); !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	p, _ := res.Graph.Package("pkg:golang/example.com/b@v0.2.0")
	if len(p.Locations) != 1 || p.Locations[0] != (domain.Location{Path: "go.mod", Line: 7}) {
		t.Errorf("locations = %v", p.Locations)
	}
}

func TestGoModReplace(t *testing.T) {
	res, err := parse(t, map[string]string{"sub/go.mod": `module example.com/app

go 1.22.0

require (
	example.com/a v1.0.0
	example.com/b v1.0.0 // indirect
	example.com/local v1.0.0
	example.com/same v1.0.0
)

replace example.com/a => example.com/fork/a v1.0.1
replace example.com/b v1.0.0 => example.com/b v1.0.5
replace example.com/b => example.com/b v1.0.9
replace example.com/local => ../local
replace example.com/same v0.9.0 => example.com/same v0.9.1
replace example.com/unused => example.com/unused v1.0.0
`}, "sub/go.mod")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"example.com/b@v1.0.5 transitive",
		"example.com/fork/a@v1.0.1 direct *",
		"example.com/same@v1.0.0 direct *",
	}
	if got := summary(t, res); !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestGoModDuplicateRequirementsUseHighest(t *testing.T) {
	res, err := parse(t, map[string]string{"go.mod": `module m
go 1.21
require example.com/a v1.2.0 // indirect
require example.com/a v1.10.0 // indirect
require example.com/a v1.3.0
`}, "go.mod")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com/a@v1.10.0 direct *"}
	if got := summary(t, res); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestGoModEmptyAndLegacyWithoutRequirements(t *testing.T) {
	for _, src := range []string{"module x\n", "module x\n\ngo 1.12\n", "module x\ngo 1.23\ntoolchain go1.23.4\n"} {
		res, err := parse(t, map[string]string{"go.mod": src}, "go.mod")
		if err != nil {
			t.Errorf("%q: %v", src, err)
			continue
		}
		if res.Graph.Len() != 0 {
			t.Errorf("%q: %d packages", src, res.Graph.Len())
		}
	}
}

func TestGoModLegacyNeedsGoSum(t *testing.T) {
	mod := "module x\n\ngo 1.16\n\nrequire example.com/a v1.0.0\n"
	_, err := parse(t, map[string]string{"go.mod": mod}, "go.mod")
	if err == nil || !strings.Contains(err.Error(), "go.sum") {
		t.Fatalf("err = %v, want a missing go.sum error", err)
	}
	// No go directive means go 1.16.
	_, err = parse(t, map[string]string{"a/go.mod": "module x\nrequire example.com/a v1.0.0\n"}, "a/go.mod")
	if err == nil || !strings.Contains(err.Error(), "go 1.16.0") {
		t.Fatalf("err = %v, want a legacy error", err)
	}
	// A release candidate of 1.17 predates pruning too.
	_, err = parse(t, map[string]string{"go.mod": "module x\ngo 1.17rc1\nrequire example.com/a v1.0.0\n"}, "go.mod")
	if err == nil {
		t.Fatal("go 1.17rc1 treated as pruned")
	}
	res, err := parse(t, map[string]string{"go.mod": mod, "go.sum": ""}, "go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com/a@v1.0.0 direct *"}; !slices.Equal(summary(t, res), want) {
		t.Errorf("got %q", summary(t, res))
	}
}

func TestGoModErrors(t *testing.T) {
	for name, src := range map[string]string{
		"no module":            "go 1.21\nrequire example.com/a v1.0.0\n",
		"syntax":               "module x\nrequire (\n",
		"unknown directive":    "module x\nfrobnicate y\n",
		"short version":        "module x\ngo 1.21\nrequire example.com/a v1.0\n",
		"branch name":          "module x\ngo 1.21\nrequire example.com/a master\n",
		"major mismatch":       "module x\ngo 1.21\nrequire example.com/a v2.0.0\n",
		"bad incompatible":     "module x\ngo 1.21\nrequire example.com/a v1.0.0+incompatible\n",
		"bad path":             "module x\ngo 1.21\nrequire Example..com/a v1.0.0\n",
		"self requirement":     "module example.com/x\ngo 1.21\nrequire example.com/x v1.0.0\n",
		"excluded requirement": "module x\ngo 1.21\nrequire example.com/a v1.0.0\nexclude example.com/a v1.0.0\n",
		"conflicting replace":  "module x\ngo 1.21\nreplace example.com/a => example.com/b v1.0.0\nreplace example.com/a => example.com/c v1.0.0\n",
		"bad replacement":      "module x\ngo 1.21\nreplace example.com/a => example.com/b v2.0.0\n",
		"bad go version":       "module x\ngo 1.21.x\n",
	} {
		if _, err := parse(t, map[string]string{"go.mod": src}, "go.mod"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestGoModRepeatedIdenticalReplaceIsAccepted(t *testing.T) {
	src := "module x\ngo 1.21\nrequire example.com/a v1.0.0\nreplace example.com/a => example.com/b v1.0.0\nreplace example.com/a => example.com/b v1.0.0\n"
	res, err := parse(t, map[string]string{"go.mod": src}, "go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com/b@v1.0.0 direct *"}; !slices.Equal(summary(t, res), want) {
		t.Errorf("got %q", summary(t, res))
	}
}

func TestGoModRejectsQueries(t *testing.T) {
	for name, src := range map[string]string{
		"require":     "module x\ngo 1.21\nrequire example.com/a v1.2\n",
		"block":       "module x\ngo 1.21\nrequire (\n\texample.com/a v1\n)\n",
		"quoted":      "module x\ngo 1.21\nrequire \"example.com/a\" \"v1.2\"\n",
		"replace new": "module x\ngo 1.21\nreplace example.com/a => example.com/b v1.2\n",
		"replace old": "module x\ngo 1.21\nreplace example.com/a v1.2 => example.com/b v1.2.0\n",
	} {
		_, err := parse(t, map[string]string{"go.mod": src}, "go.mod")
		if err == nil || !strings.Contains(err.Error(), "query") {
			t.Errorf("%s: err = %v, want a query error", name, err)
		}
	}
	src := "module x\ngo 1.21\nrequire \"example.com/a\" \"v1.2.0\"\nreplace (\n\t\"example.com/a\" \"v1.2.0\" => \"example.com/b\" \"v1.3.0\"\n)\n"
	res, err := parse(t, map[string]string{"go.mod": src}, "go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com/b@v1.3.0 direct *"}; !slices.Equal(summary(t, res), want) {
		t.Errorf("got %q", summary(t, res))
	}
}
