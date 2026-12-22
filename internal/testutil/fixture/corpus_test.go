// SPDX-License-Identifier: AGPL-3.0-or-later

package fixture

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestCorpus validates every case of the shared regression corpus.
func TestCorpus(t *testing.T) {
	cases, err := Discover(testutil.FixturesDir(t))
	if err != nil {
		t.Fatalf("corpus is invalid:\n%v", err)
	}
	if len(cases) == 0 {
		t.Fatal("corpus has no cases")
	}
	for _, c := range cases {
		t.Run(c.ID(), func(t *testing.T) {
			for _, in := range c.Expected.Inputs {
				if _, err := os.Stat(c.Path(in)); err != nil {
					t.Errorf("input %s: %v", in, err)
				}
			}
		})
	}
}

const validCase = `{
  "schema_version": 1,
  "description": "synthetic",
  "ecosystem": "npm",
  "inputs": ["package-lock.json"],
  "exit_code": 0,
  "packages": [],
  "findings": [],
  "coverage": {"status": "complete", "parsed": ["package-lock.json"]}
}`

func TestDiscoverSyntheticTree(t *testing.T) {
	root := temprepo.New(t, map[string]string{
		"README.md":                    "docs",
		"schema/expected.schema.json":  "{}",
		"npm/b-case/expected.json":     validCase,
		"npm/b-case/package-lock.json": "{}",
		"npm/a-case/expected.json":     validCase,
		"npm/a-case/package-lock.json": "{}",
		"pypi/clean/expected.json":     strings.Replace(validCase, `"npm"`, `"pypi"`, 1),
		"pypi/clean/package-lock.json": "{}",
	}, temprepo.Options{})
	cases, err := Discover(root)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range cases {
		ids = append(ids, c.ID())
	}
	if got := strings.Join(ids, ","); got != "npm/a-case,npm/b-case,pypi/clean" {
		t.Errorf("case IDs = %s", got)
	}
}

func TestDiscoverReportsBrokenCases(t *testing.T) {
	root := temprepo.New(t, map[string]string{
		"npm/ok/expected.json":            validCase,
		"npm/ok/package-lock.json":        "{}",
		"npm/no-expected/package.json":    "{}",
		"npm/wrong-eco/expected.json":     strings.Replace(validCase, `"npm"`, `"pypi"`, 1),
		"npm/wrong-eco/package-lock.json": "{}",
		"npm/missing-input/expected.json": validCase,
		"npm/stray.txt":                   "x",
		"npm/Bad Name/expected.json":      validCase,
		"Bad_Eco/x/expected.json":         validCase,
	}, temprepo.Options{})
	cases, err := Discover(root)
	if err == nil {
		t.Fatal("Discover reported no error for a broken corpus")
	}
	if len(cases) != 1 || cases[0].ID() != "npm/ok" {
		t.Errorf("valid cases = %v, want only npm/ok", cases)
	}
	msg := err.Error()
	for _, want := range []string{
		"npm/no-expected", "does not match directory", "npm/missing-input", "stray.txt",
		"Bad Name", "Bad_Eco",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q:\n%s", want, msg)
		}
	}
}

func TestLoadCaseRejectsInputOutsideCase(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra privileges on Windows")
	}
	root := temprepo.New(t, map[string]string{
		"secret/package-lock.json": "{}",
		"npm/link/expected.json":   strings.Replace(validCase, `"package-lock.json"]`, `"sub/package-lock.json"]`, 1),
	}, temprepo.Options{})
	// npm/link/sub -> ../../secret: the input path stays lexically inside
	// the case but resolves outside it.
	if err := os.Symlink(filepath.Join("..", "..", "secret"), filepath.Join(root, "npm", "link", "sub")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCase(filepath.Join(root, "npm", "link")); err == nil {
		t.Fatal("LoadCase accepted an input reached through a symlink leaving the case")
	}
}

func TestLoadCaseRejectsDirectoryInputAndExpectedAsInput(t *testing.T) {
	root := temprepo.New(t, map[string]string{
		"npm/dir/expected.json":      validCase,
		"npm/dir/package-lock.json/": "",
		"npm/self/expected.json":     strings.Replace(validCase, `"inputs": ["package-lock.json"]`, `"inputs": ["package-lock.json", "expected.json"]`, 1),
		"npm/self/package-lock.json": "{}",
	}, temprepo.Options{})
	if _, err := LoadCase(filepath.Join(root, "npm", "dir")); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("directory input: err = %v", err)
	}
	if _, err := LoadCase(filepath.Join(root, "npm", "self")); err == nil || !strings.Contains(err.Error(), "cannot be an input") {
		t.Errorf("expected.json as input: err = %v", err)
	}
}

func TestCasePath(t *testing.T) {
	c := &Case{Dir: filepath.Join("x", "npm", "c")}
	if got, want := c.Path("a/b.json"), filepath.Join("x", "npm", "c", "a", "b.json"); got != want {
		t.Errorf("Path = %q, want %q", got, want)
	}
}
