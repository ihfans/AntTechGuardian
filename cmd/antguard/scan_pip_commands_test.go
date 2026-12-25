// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// A requirements file without a telling name is found through the command
// that installs it. The exit codes are those of a scan with a database.
func TestScanPipCommands(t *testing.T) {
	const docker = "FROM scratch\nCOPY . /srv\nWORKDIR /srv\nRUN pip install -r "
	const workflow = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    permissions: {}\n    steps:\n      - run: pip install -r "
	const pin = "antguard-fixture-named==1.0\n"
	outside := temprepo.New(t, map[string]string{"secret.lst": "antguard-fixture-secret==1.0\n"}, temprepo.Options{})
	for name, tt := range map[string]struct {
		files map[string]string
		link  string // to the file outside
		exit  int
		// packages are the PyPI packages, entries the unresolved ones.
		packages, entries, scanned string
	}{
		"Dockerfile": {
			files: map[string]string{"Dockerfile": docker + "deps/base.lst\n", "deps/base.lst": pin},
			exit:  0, packages: "antguard-fixture-named", scanned: "Dockerfile deps/base.lst",
		},
		"workflow": {
			files: map[string]string{".github/workflows/ci.yml": workflow + "ci/tools\n", "ci/tools": pin + "-r more\n", "ci/more": "antguard-fixture-more==1.0\n"},
			exit:  0, packages: "antguard-fixture-more antguard-fixture-named", scanned: ".github/workflows/ci.yml ci/tools",
		},
		"list of names": {
			files: map[string]string{"Dockerfile": docker + "names.txt\n", "names.txt": "antguard-fixture-named\n"},
			exit:  0, entries: "antguard-fixture-named", scanned: "Dockerfile names.txt",
		},
		"no command": {
			files: map[string]string{"Dockerfile": "FROM scratch\n", "deps/base.lst": pin, "names.txt": "word\n"},
			exit:  0, scanned: "Dockerfile",
		},
		"usual name": {
			files: map[string]string{"Dockerfile": docker + "requirements.txt\n", "requirements.txt": pin},
			exit:  0, packages: "antguard-fixture-named", scanned: "Dockerfile requirements.txt",
		},
		"cannot be read": {
			files: map[string]string{"Dockerfile": docker + "base.lst\n", "base.lst": "not a requirement\n"},
			exit:  3, scanned: "Dockerfile base.lst",
		},
		"missing": {
			files: map[string]string{"Dockerfile": docker + "base.lst\n"},
			exit:  0, entries: "-r base.lst (not among the scanned files)", scanned: "Dockerfile",
		},
		"not known": {
			files: map[string]string{".github/workflows/ci.yml": workflow + "${{ matrix.f }}\n"},
			exit:  0, entries: "-r ${{ matrix.f }} (path not known)", scanned: ".github/workflows/ci.yml",
		},
		"excluded": {
			files: map[string]string{"Dockerfile": docker + "old/base.lst\n", "old/base.lst": pin, ".antguard.yaml": excludeConfig("old/", day(30))},
			exit:  0, entries: "-r old/base.lst (excluded from the scan)", scanned: "Dockerfile",
		},
		"link out of the directory": {
			files: map[string]string{"Dockerfile": docker + "base.lst\n"}, link: "base.lst",
			exit: 3, scanned: "Dockerfile base.lst",
		},
		"parent directory": {
			files: map[string]string{".github/workflows/ci.yml": workflow + "../secret.lst\n"},
			exit:  0, entries: "-r ../secret.lst (not among the scanned files)", scanned: ".github/workflows/ci.yml",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := temprepo.New(t, tt.files, temprepo.Options{})
			if tt.link != "" {
				if err := os.Symlink(filepath.Join(outside, "secret.lst"), filepath.Join(dir, tt.link)); err != nil {
					t.Skipf("symbolic links not available: %v", err)
				}
			}
			r := scanIn(t, dir, "scan", "--output", "json")
			if strings.Contains(r.stdout, "antguard-fixture-secret") {
				t.Error("a file outside of the directory was read")
			}
			rep := decodeScan(t, r)
			var packages, entries, files []string
			for _, p := range rep.Packages {
				if p.Ecosystem == "PyPI" {
					packages = append(packages, p.Name)
				}
			}
			for _, q := range rep.Unresolved {
				if q.Ecosystem == "PyPI" {
					entries = append(entries, q.Name+q.Source)
				}
			}
			for _, f := range rep.Coverage.Files {
				files = append(files, f.Path)
			}
			slices.Sort(packages)
			for _, x := range [][2]string{
				{strings.Join(packages, " "), tt.packages}, {strings.Join(entries, " "), tt.entries}, {strings.Join(files, " "), tt.scanned},
			} {
				if x[0] != x[1] {
					t.Errorf("got %q, want %q", x[0], x[1])
				}
			}
			if int(r.code) != tt.exit {
				t.Errorf("exit code %d, want %d\n%s", r.code, tt.exit, r.stderr)
			}
		})
	}
}
