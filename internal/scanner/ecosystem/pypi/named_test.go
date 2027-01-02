// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// parseNamed returns the packages that a named file installs, each with the
// places it comes from, and after them the entries without a version.
func parseNamed(t testing.TB, files map[string]string, p string, use scanner.NamedUse) (string, error) {
	t.Helper()
	fsys := fstest.MapFS{}
	for f, text := range files {
		fsys[f] = &fstest.MapFile{Data: []byte(text)}
	}
	res, err := Adapter{}.ParseNamed(context.Background(), fsys, p, use)
	if err != nil {
		return "", err
	}
	var out, open []string
	for _, k := range res.Graph.Keys() {
		pkg, _ := res.Graph.Package(k)
		s := pkg.Name + "==" + pkg.Version
		for _, l := range pkg.Locations {
			s += fmt.Sprintf(" %s:%d", l.Path, l.Line)
		}
		out = append(out, s)
	}
	for _, r := range res.Requirements {
		if !r.Resolved() {
			open = append(open, r.Name+r.Specifier)
		}
	}
	slices.Sort(out)
	return strings.Join(append(out, open...), "; "), nil
}

func TestParseNamedConstraints(t *testing.T) {
	files := map[string]string{
		"a.lst":            "flask>=1\nclick==8.0\nrich\n",
		"c1":               "Flask==1.0\nclick==7.0\njinja2==3.0\n",
		"c2":               "flask==2.0\nrich==13.0\n",
		"old":              "flask==0.5\n",
		"broken":           "flask==1.0\nnot a requirement\n",
		"own.lst":          "-c c1\nflask\nrich\n",
		"more.lst":         "-r a.lst\n",
		"extra":            "-r extra.lst\nflask==3.0\n",
		"extra.lst":        "tool==1.0\n",
		"deps.in":          "flask\nrich\n",
		"deps.txt":         "# pip-compile deps.in\nrich==12.0\n",
		"p/pyproject.toml": "[project]\nname = \"x\"\ndependencies = [\"flask\"]\n",
	}
	sets := func(s ...[]string) scanner.NamedUse { return scanner.NamedUse{Constraints: s} }
	for name, tt := range map[string]struct {
		path string
		use  scanner.NamedUse
		want string
	}{
		"none":                    {"a.lst", sets(), "click==8.0 a.lst:2; flask>=1; rich"},
		"one file":                {"a.lst", sets([]string{"c1"}), "click==8.0 a.lst:2; flask==1.0 a.lst:1 c1:1; rich"},
		"two files":               {"a.lst", sets([]string{"c1", "c2"}), "click==8.0 a.lst:2; rich==13.0 a.lst:3 c2:2; flask>=1"},
		"two commands":            {"a.lst", sets([]string{"c1"}, []string{"c2"}), "click==8.0 a.lst:2; flask==1.0 a.lst:1 c1:1; flask==2.0 a.lst:1 c2:1; rich==13.0 a.lst:3 c2:2; rich"},
		"one without":             {"a.lst", sets(nil, []string{"c2"}), "click==8.0 a.lst:2; flask==2.0 a.lst:1 c2:1; rich==13.0 a.lst:3 c2:2; flask>=1; rich"},
		"outside of range":        {"a.lst", sets([]string{"old"}), "click==8.0 a.lst:2; flask>=1; rich"},
		"broken":                  {"a.lst", sets([]string{"broken"}), "click==8.0 a.lst:2; flask>=1; rich"},
		"missing":                 {"a.lst", sets([]string{"gone"}), "click==8.0 a.lst:2; flask>=1; rich"},
		"another one in the file": {"own.lst", sets([]string{"c2"}), "flask==1.0 own.lst:2 c1:1; rich==13.0 own.lst:3 c2:2"},
		"included file":           {"more.lst", sets([]string{"c2"}), "click==8.0 a.lst:2; flask==2.0 a.lst:1 c2:1; rich==13.0 a.lst:3 c2:2"},
		// What a constraints file includes with -r is reported for that file.
		"requirements in constraints": {"deps.txt", sets([]string{"extra"}), "rich==12.0 deps.txt:2"},
		"input next to its result":    {"deps.in", sets([]string{"c1"}), "flask==1.0 deps.in:1 c1:1"},
		"constraints file":            {"c1", scanner.NamedUse{Constraint: true}, ""},
		"project":                     {"p/pyproject.toml", sets([]string{"c1"}), "flask"},
	} {
		got, err := parseNamed(t, files, tt.path, tt.use)
		if err != nil || got != tt.want {
			t.Errorf("%s:\n got %s, %v\nwant %s", name, got, err, tt.want)
		}
	}
	if got, err := parseNamed(t, files, "broken", scanner.NamedUse{Constraint: true}); err == nil {
		t.Errorf("%q and no error", got)
	}
}

// The indexes that a constraints file declares are asked for the whole command.
func TestParseNamedConstraintsIndex(t *testing.T) {
	fsys := fstest.MapFS{"a": {Data: []byte("x\n")}, "c": {Data: []byte("--extra-index-url " + corpURL + "\nx==1.0\n")}}
	res, err := Adapter{}.ParseNamed(context.Background(), fsys, "a", scanner.NamedUse{Constraints: [][]string{{"c"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(res.Registries, func(r domain.RegistryRef) bool { return r.Covers == "a" && r.Location.Path == "c" }) {
		t.Errorf("registries %+v", res.Registries)
	}
}

func FuzzNamedConstraints(f *testing.F) {
	f.Add("a\nb>=2\nc==1\n", "a==1\nb==1\n", "-r x\nb==3\n--index-url https://x.invalid\n")
	f.Add("-c c1\na\n", "a==1\n", "not a requirement\n")
	f.Fuzz(func(t *testing.T, file, c1, c2 string) {
		fsys := fstest.MapFS{"x": {Data: []byte(file)}, "c1": {Data: []byte(c1)}, "c2": {Data: []byte(c2)}}
		parse := func(sets ...[]string) (*domain.ParseResult, error) {
			return Adapter{}.ParseNamed(context.Background(), fsys, "x", scanner.NamedUse{Constraints: sets})
		}
		plain, err := parse()
		res, cerr := parse([]string{"c1"}, []string{"c1", "c2"})
		if err != nil {
			return
		}
		if checkResult(t, res, cerr); cerr != nil {
			t.Fatalf("constraints make the file unreadable: %v", cerr)
		}
		// Constraints add versions, never packages, and take nothing away.
		names := map[string]bool{}
		for _, r := range plain.Requirements {
			names[normalizeName(r.Name)] = true
		}
		for _, k := range plain.Graph.Keys() {
			if _, ok := res.Graph.Package(k); !ok {
				t.Fatalf("%s is gone", k)
			}
		}
		for _, k := range res.Graph.Keys() {
			if p, _ := res.Graph.Package(k); !names[normalizeName(p.Name)] {
				t.Fatalf("%s is only constrained", k)
			}
		}
	})
}
