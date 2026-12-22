// SPDX-License-Identifier: AGPL-3.0-or-later

package golang_test

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/golang"
)

// sum is a syntactically valid h1 hash.
const sum = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="

func TestGoSumPrunedContributesNothing(t *testing.T) {
	res, err := parse(t, map[string]string{
		"go.mod": "module x\ngo 1.21\nrequire example.com/a v1.0.0\n",
		"go.sum": "example.com/a v1.0.0 " + sum + "\nexample.com/a v1.0.0/go.mod " + sum + "\n\n" +
			"example.com/old v0.1.0 " + sum + "\n",
	}, "go.sum")
	if err != nil {
		t.Fatal(err)
	}
	if res.Graph.Len() != 0 {
		t.Errorf("go.sum of a pruned module reported %v", summary(t, res))
	}
}

func TestGoSumLegacySupplement(t *testing.T) {
	res, err := parse(t, map[string]string{
		"m/go.mod": "module example.com/x\ngo 1.14\nrequire example.com/a v1.0.0\nreplace example.com/r => example.com/r2 v0.2.0\nexclude example.com/t v1.1.0\n",
		"m/go.sum": strings.Join([]string{
			"example.com/a v1.0.0 " + sum,
			"example.com/a v0.9.0 " + sum, // required path: owned by go.mod
			"example.com/t v1.0.0 " + sum,
			"example.com/t v1.1.0 " + sum, // excluded
			"example.com/t v1.0.0-rc.1 " + sum,
			"example.com/g v1.0.0/go.mod " + sum, // go.mod only
			"example.com/r v0.1.0 " + sum,        // replaced
			"example.com/x v0.0.1 " + sum,        // main module
			"",
		}, "\r\n"),
	}, "m/go.sum")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com/r2@v0.2.0 transitive", "example.com/t@v1.0.0 transitive"}
	if got := summary(t, res); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	p, _ := res.Graph.Package("pkg:golang/example.com/t@v1.0.0")
	if p.Locations[0].Path != "m/go.sum" || p.Locations[0].Line != 3 {
		t.Errorf("location = %v", p.Locations)
	}
}

func TestGoSumWithoutGoMod(t *testing.T) {
	_, err := parse(t, map[string]string{"go.sum": "example.com/a v1.0.0 " + sum + "\n"}, "go.sum")
	if err == nil || !strings.Contains(err.Error(), "no go.mod") {
		t.Errorf("err = %v", err)
	}
}

func TestGoSumUnreadableGoModIsNotMissing(t *testing.T) {
	fsys := fstest.MapFS{
		"go.sum": {Data: []byte("")},
		"go.mod": {Mode: fs.ModeDir},
	}
	_, err := golang.Adapter{}.Parse(t.Context(), fsys, "go.sum")
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
}

func TestGoSumMalformed(t *testing.T) {
	for name, line := range map[string]string{
		"two fields":     "example.com/a v1.0.0",
		"four fields":    "example.com/a v1.0.0 " + sum + " extra",
		"bad version":    "example.com/a 1.0.0 " + sum,
		"bad path":       "-bad v1.0.0 " + sum,
		"major mismatch": "example.com/a v2.0.0 " + sum,
		"no hash algo":   "example.com/a v1.0.0 abcdef",
		"empty hash":     "example.com/a v1.0.0 h1:",
		"short h1":       "example.com/a v1.0.0 h1:AAAA",
		"bad base64":     "example.com/a v1.0.0 h1:!!!!",
	} {
		_, err := parse(t, map[string]string{"go.mod": "module x\ngo 1.21\n", "go.sum": line + "\n"}, "go.sum")
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// Unknown hash algorithms are tolerated, like in the go command.
	if _, err := parse(t, map[string]string{"go.mod": "module x\ngo 1.21\n", "go.sum": "example.com/a v1.0.0 h9:xyz\n"}, "go.sum"); err != nil {
		t.Errorf("unknown algorithm: %v", err)
	}
}

func TestGoSumBrokenGoMod(t *testing.T) {
	_, err := parse(t, map[string]string{"go.mod": "module x\nrequire (\n", "go.sum": ""}, "go.sum")
	if err == nil {
		t.Error("go.sum parsed next to a broken go.mod")
	}
}
