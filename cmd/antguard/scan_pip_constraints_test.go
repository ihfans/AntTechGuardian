// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// Files that commands hand to pip-sync and "uv pip sync" are read, constraints
// only give versions to what is installed, and ONBUILD instructions count.
func TestScanPipSyncAndConstraints(t *testing.T) {
	const docker = "FROM scratch\nCOPY . /srv\nWORKDIR /srv\n"
	const workflow = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    permissions: {}\n    steps:\n      - run: "
	const pin = "antguard-fixture-named==1.0\n"
	const limits = pin + "antguard-fixture-other==2.0\n"
	for name, tt := range map[string]struct {
		files map[string]string
		exit  int
		// packages are those of PyPI, entries the unresolved ones.
		packages, entries, scanned string
	}{
		"uv pip sync": {
			files:    map[string]string{"Dockerfile": docker + "RUN uv pip sync --system base.lst\n", "base.lst": pin},
			packages: "antguard-fixture-named@1.0", scanned: "Dockerfile base.lst",
		},
		"pip-sync": {
			files:    map[string]string{".github/workflows/ci.yml": workflow + "pip-sync ci/tools gone\n", "ci/tools": pin},
			packages: "antguard-fixture-named@1.0", entries: "pip-sync gone (not among the scanned files)", scanned: ".github/workflows/ci.yml ci/tools",
		},
		"constraints install nothing": {
			files:   map[string]string{"Dockerfile": docker + "RUN pip install -c limits.lst .\n", "limits.lst": limits},
			scanned: "Dockerfile limits.lst",
		},
		"constraints give a version": {
			files:    map[string]string{"Dockerfile": docker + "RUN pip install -r base.lst -c limits.lst\n", "limits.lst": limits, "base.lst": "antguard-fixture-named\n"},
			packages: "antguard-fixture-named@1.0", scanned: "Dockerfile base.lst limits.lst",
		},
		"constraints for a usual name": {
			files:    map[string]string{".github/workflows/ci.yml": workflow + "uv pip install -r requirements.txt --constraints limits.lst\n", "limits.lst": limits, "requirements.txt": "antguard-fixture-named\nantguard-fixture-open\n"},
			packages: "antguard-fixture-named@1.0", entries: "antguard-fixture-open", scanned: ".github/workflows/ci.yml limits.lst requirements.txt",
		},
		"another command without them": {
			files:    map[string]string{"Dockerfile": docker + "RUN pip install -r base.lst -c limits.lst\nRUN pip install -r base.lst\n", "limits.lst": limits, "base.lst": "antguard-fixture-named\n"},
			packages: "antguard-fixture-named@1.0", entries: "antguard-fixture-named", scanned: "Dockerfile base.lst limits.lst",
		},
		"constraints missing": {
			files:   map[string]string{"Dockerfile": docker + "RUN pip install -r base.lst -c gone.lst -c https://example.invalid/c.txt\n", "base.lst": "antguard-fixture-named\n"},
			entries: "antguard-fixture-named", scanned: "Dockerfile base.lst",
		},
		"constraints not readable": {
			files: map[string]string{"Dockerfile": docker + "RUN pip install -r base.lst -c limits.lst\n", "limits.lst": "not a requirement\n", "base.lst": pin},
			exit:  3, packages: "antguard-fixture-named@1.0", scanned: "Dockerfile base.lst limits.lst",
		},
		"ONBUILD": {
			files:    map[string]string{"Dockerfile": "FROM scratch\nONBUILD COPY base.lst /r\nONBUILD RUN pip install -r /r\n", "base.lst": pin},
			packages: "antguard-fixture-named@1.0", scanned: "Dockerfile base.lst",
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := scanIn(t, temprepo.New(t, tt.files, temprepo.Options{}), "scan", "--output", "json")
			rep := decodeScan(t, r)
			var packages, entries, files []string
			for _, p := range rep.Packages {
				if p.Ecosystem == "PyPI" {
					packages = append(packages, p.Name+"@"+p.Version)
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
