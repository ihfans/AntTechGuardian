// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// A vulnerable pin must be found under every common name of a requirements
// file, and a text that only shares the name must not fail the scan.
func TestScanRequirementsNames(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-j8r2-6x86-q33q"))
	const pin, prose = "requests==2.30.0\n", "The system must store orders for ten years.\n"
	for _, tt := range []struct {
		file, content     string
		code              domain.ExitCode
		findings, skipped int
	}{
		{"requirements/prod.txt", pin, domain.ExitOK, 1, 0}, // a warning
		{"dev_requirements.txt", pin, domain.ExitOK, 1, 0},
		{"test-requirements.txt", pin, domain.ExitOK, 1, 0},
		{"requirements/prod.txt", pin + prose, domain.ExitIncomplete, 0, 0},
		{"requirements/notes.txt", prose, domain.ExitOK, 0, 1},
		{"system-requirements.txt", prose, domain.ExitOK, 0, 1},
	} {
		dir := temprepo.New(t, map[string]string{tt.file: tt.content}, temprepo.Options{})
		r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
		rep := decodeScan(t, r)
		if r.code != tt.code || len(rep.Findings) != tt.findings || len(rep.Skipped) != tt.skipped {
			t.Errorf("%s %q: exit %d, findings %+v, skipped %+v", tt.file, tt.content, r.code, rep.Findings, rep.Skipped)
			continue
		}
		if tt.skipped == 1 && (rep.Skipped[0].Reason != "not_dependency_file" || rep.Skipped[0].Incomplete || !rep.Coverage.Complete) {
			t.Errorf("%s: skipped %+v, coverage %+v", tt.file, rep.Skipped, rep.Coverage)
		}
		if tt.findings == 1 && (len(rep.Remediations) != 1 || rep.Remediations[0].Manager != "pip") {
			t.Errorf("%s: remediations %+v, want one for pip", tt.file, rep.Remediations)
		}
	}
}
