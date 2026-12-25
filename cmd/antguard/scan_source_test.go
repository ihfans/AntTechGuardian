// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestScanForeignSources: crates from git and another registry, with
// RUSTSEC-2021-0003 (smallvec before 0.6.14 and 1.0.0 to 1.6.1).
func TestScanForeignSources(t *testing.T) {
	setClock(t, textNow)
	adv := osvRecord(t, "RUSTSEC-2021-0003")
	adv.Provenance.FetchedAt = textNow.Add(-time.Hour)
	db := newTestDB(t, textNow.Add(-time.Hour), []domain.Ecosystem{domain.EcosystemCratesIO}, adv)
	const git = "git+https://user:s3cret@github.com/acme/rust-smallvec?rev=1#0123456789abcdef0123456789abcdef01234567"
	project := func(version, source string) string {
		return temprepo.New(t, map[string]string{"Cargo.lock": "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"smallvec\",\n]\n\n" +
			"[[package]]\nname = \"smallvec\"\nversion = \"" + version + "\"\nsource = \"" + source + "\"\n"}, temprepo.Options{})
	}
	for _, tt := range []struct {
		name, version, source, kind string
		findings, open              int
		identity                    domain.ConfidenceLevel
		status                      string
		code                        domain.ExitCode // of explain
	}{
		{"public_fixed", "1.6.1", "registry+https://github.com/rust-lang/crates.io-index", "", 0, 0, 0, explainNotAffected, domain.ExitOK},
		{"git_fixed", "1.6.1", git, "vcs", 0, 1, 0, explainNotChecked, domain.ExitIncomplete},
		{"git_affected", "1.6.0", git, "vcs", 1, 0, domain.ConfidenceLow, explainAffected, domain.ExitOK},
		{"registry_fixed", "1.6.1", "sparse+https://crates.example.invalid/index/", "other_host", 0, 1, 0, explainNotChecked, domain.ExitIncomplete},
		{"registry_affected", "1.6.0", "sparse+https://crates.example.invalid/index/", "other_host", 1, 0, domain.ConfidenceMedium, explainAffected, domain.ExitOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := project(tt.version, tt.source)
			r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
			rep := decodeScan(t, r)
			found := rep.findingsOf(checkAdvisory)
			if len(found) != tt.findings || len(rep.NotChecked) != tt.open || len(rep.Undetermined) != 0 {
				t.Fatalf("exit %d, findings %d, not checked %+v", r.code, len(found), rep.NotChecked)
			}
			if tt.findings > 0 && (found[0].Confidence.PackageIdentification != tt.identity || r.code != domain.ExitPolicyFail) {
				t.Errorf("exit %d, confidence %+v", r.code, found[0].Confidence)
			}
			// A fork with a higher number is no proof of a fix.
			if tt.findings > 0 {
				if u := rep.Remediations; len(u) != 1 || (u[0].Target == "") != (tt.kind == "vcs") || (u[0].Status == "other_source") != (tt.kind == "vcs") {
					t.Errorf("remediations %+v", u)
				}
			}
			if tt.open > 0 && rep.NotChecked[0].SourceKind != tt.kind {
				t.Errorf("not checked %+v", rep.NotChecked[0])
			}
			e, exp := explainIn(t, dir, db, "RUSTSEC-2021-0003")
			if e.code != tt.code || exp.Status != tt.status || (len(exp.NotAffected) > 0) != (tt.kind == "") {
				t.Errorf("explain: exit %d status %s", e.code, exp.Status)
			}
			text := scanIn(t, dir, "scan", "--db-path", db)
			if strings.Contains(r.stdout+text.stdout+e.stdout, "s3cret") {
				t.Error("credentials in the report")
			}
			if tt.kind != "vcs" {
				return
			}
			for _, lang := range []string{"en", "id"} {
				golden.AssertString(t, "source_"+tt.name+"_scan."+lang+".txt", scanIn(t, dir, "--lang", lang, "scan", "--db-path", db).stdout)
				golden.AssertString(t, "source_"+tt.name+"_explain."+lang+".txt", explainText(t, dir, db, "--lang", lang, "RUSTSEC-2021-0003").stdout)
			}
		})
	}
}
