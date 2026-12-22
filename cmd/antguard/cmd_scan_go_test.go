// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestScanGoModule checks that go.mod and go.sum are parsed end to end by
// the registered Go adapter.
func TestScanGoModule(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22.0\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v0.1.0 // indirect\n)\n",
		"go.sum": "example.com/a v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n",
	}, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--output", "json")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d; stdout %s stderr %s", r.code, r.stdout, r.stderr)
	}
	rep := decodeScan(t, r)
	if rep.Summary.Scanned != 2 || rep.Summary.Packages != 2 || rep.Summary.Direct != 1 || rep.Summary.Transitive != 1 ||
		!rep.Coverage.Complete {
		t.Errorf("summary %+v coverage %+v", rep.Summary, rep.Coverage)
	}
}

// TestScanBrokenGoModFailsClosed checks that a go.mod the adapter cannot
// trust is a parse error with exit code 3.
func TestScanBrokenGoModFailsClosed(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22.0\n\nrequire example.com/a v1.2\n",
	}, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--output", "json")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("exit %d, want 3", r.code)
	}
	rep := decodeScan(t, r)
	if len(rep.Exit.Reasons) != 1 || rep.Exit.Reasons[0].Code != domain.ReasonParseError ||
		len(rep.Coverage.Files) != 1 || !strings.Contains(rep.Coverage.Files[0].Detail, "query") {
		t.Errorf("exit %+v coverage %+v", rep.Exit, rep.Coverage)
	}
}
