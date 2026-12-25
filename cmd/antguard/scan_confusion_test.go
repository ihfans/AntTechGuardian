// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// confusionFiles reads one of the fixtures described in
// testdata/confusion/README.md.
func confusionFiles(t *testing.T, name string) map[string]string {
	t.Helper()
	dir := filepath.Join("testdata", "confusion", name)
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := os.ReadFile(p) //nolint:gosec // a fixture
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		files[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// confusionSummary lists "rule level file name" of the findings and
// "unknown reason name" of the entries that were not checked, sorted.
func confusionSummary(rep *scanReport) []string {
	c := rep.Confusion
	var out []string
	for _, f := range rep.findingsOf(checkConfusion) {
		out = append(out, fmt.Sprintf("%s %s %s %s", strings.TrimPrefix(f.RuleID, "AG-DEPCONF-"), f.Risk.Level, f.Location.Path, f.Evidence[0].Facts["name"]))
	}
	for _, g := range c.NotChecked {
		out = append(out, "unknown "+g.Reason+" "+g.Name)
	}
	slices.Sort(out)
	return out
}

func TestScanDetectsDependencyConfusion(t *testing.T) {
	db := newTestDB(t, time.Now(), append(slices.Clone(testEcosystems), domain.EcosystemCratesIO), osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	tests := map[string]struct {
		want           []string
		private, other int
		code           domain.ExitCode
	}{
		"npm": {[]string{
			"001 high package-lock.json @antguard-fixture/public", "001 high package-lock.json antguard-fixture-public",
			"unknown registry_not_configured @antguard-fixture/unknown",
		}, 1, 1, domain.ExitPolicyFail},
		"pnpm": {[]string{"unknown not_recorded @antguard-fixture/public"}, 0, 0, domain.ExitOK},
		"uv":   {[]string{"001 high uv.lock antguard-fixture-proxied", "001 high uv.lock antguard-fixture-public"}, 1, 0, domain.ExitPolicyFail},
		"requirements": {[]string{
			"002 high requirements-base.txt antguard-fixture-included", "002 high requirements.txt antguard-fixture-pinned",
			"002 high requirements.txt antguard-fixture-range",
		}, 0, 0, domain.ExitPolicyFail},
		"pipenv": {[]string{"001 high Pipfile.lock antguard-fixture-public", "002 high Pipfile.lock antguard-fixture-any"}, 1, 0, domain.ExitPolicyFail},
		"pipenv-all-sources": {[]string{
			"002 high Pipfile.lock antguard-fixture-any", "002 high Pipfile.lock antguard-fixture-private", "002 high Pipfile.lock antguard-fixture-public",
		}, 0, 0, domain.ExitPolicyFail},
		"cargo": {[]string{"001 high Cargo.lock antguard_fixture_public"}, 1, 0, domain.ExitPolicyFail},
		"cargo-manifest": {[]string{
			"001 high Cargo.toml antguard-fixture-pinned", "001 high Cargo.toml antguard-fixture-public",
			"unknown manifest antguard-fixture-patched", "unknown manifest antguard-fixture-unknown",
		}, 1, 1, domain.ExitPolicyFail},
		"pipfile": {[]string{
			"001 high Pipfile antguard-fixture-pinned", "001 high Pipfile antguard-fixture-public", "002 high Pipfile antguard-fixture-any",
			"unknown manifest antguard-fixture-unknown",
		}, 1, 1, domain.ExitPolicyFail},
		"python-tools": {[]string{
			"001 high poetry/pyproject.toml antguard-fixture-public",
			"002 high pixi/pixi.toml antguard-fixture-any", "002 high rye/pyproject.toml antguard-fixture-pinned", "002 high uv/pyproject.toml antguard-fixture-any",
			"unknown manifest antguard-fixture-unknown", "unknown manifest antguard-fixture-unknown",
		}, 4, 0, domain.ExitPolicyFail},
		"pipfile-without-source": {[]string{"unknown manifest antguard-fixture-any"}, 0, 0, domain.ExitOK},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			files := confusionFiles(t, name)
			dir := temprepo.New(t, files, temprepo.Options{})
			r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
			if r.code != tt.code {
				t.Errorf("exit %d, want %d; stderr: %s", r.code, tt.code, r.stderr)
			}
			if text := scanIn(t, dir, "scan", "--db-path", db); strings.Contains(r.stdout+r.stderr+text.stdout+text.stderr, "SECRETVALUE") {
				t.Error("a credential is in the report")
			}
			rep := decodeScan(t, r)
			c := rep.Confusion
			if got := confusionSummary(&rep); !slices.Equal(got, tt.want) {
				t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
			if c.Private != tt.private || c.OtherSource != tt.other {
				t.Errorf("private %d, other %d, want %d and %d", c.Private, c.OtherSource, tt.private, tt.other)
			}
			for _, f := range rep.findingsOf(checkConfusion) {
				if f.Kind != "rule" || !strings.HasPrefix(f.ID, "agf1-") || f.Risk.Model != "dependency-confusion/v1" ||
					f.Policy == nil || f.Policy.Action != domain.PolicyFail {
					t.Errorf("incomplete finding %+v", f)
				}
			}
			// The same project without the declaration.
			_, rest, _ := strings.Cut(files[".antguard.yaml"], "registries:")
			files[".antguard.yaml"] = "registries:" + rest
			r = scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
			rep = decodeScan(t, r)
			if c := rep.Confusion; len(c.Declared) != 0 || len(rep.findingsOf(checkConfusion)) != 0 || c.Records != 0 {
				t.Errorf("without a declaration: %+v", c)
			}
		})
	}
}

func TestScanConfusionTextGolden(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for _, fixture := range []string{"npm", "requirements"} {
		dir := temprepo.New(t, confusionFiles(t, fixture), temprepo.Options{})
		for _, lang := range []string{"en", "id"} {
			t.Run(fixture+"/"+lang, func(t *testing.T) {
				r := scanIn(t, dir, "scan", "--db-path", db, "--lang", lang)
				section := ""
				for _, para := range strings.Split(r.stdout, "\n\n") {
					if strings.Contains(para, "AG-DEPCONF-") {
						section = para
					}
				}
				golden.AssertString(t, "scan_confusion_"+fixture+"."+lang+".txt", section+"\n---\n"+r.stderr)
			})
		}
	}
}

func TestScanInternalPackagesConfigErrors(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	files := npmLock("7.6.0")
	for _, bad := range []string{"npm: ['*']", "npm: ['acme*']", "npm: []", "go: [example.com/acme]", "npn: ['@acme']"} {
		files[".antguard.yaml"] = "internal_packages:\n  " + bad + "\n"
		r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db)
		if r.code != domain.ExitUsage || !strings.Contains(r.stderr, "internal_packages") {
			t.Errorf("%s: exit %d, stderr %s", bad, r.code, r.stderr)
		}
	}
}

// The policy threshold decides whether the findings fail the scan.
func TestScanConfusionPolicy(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	files := confusionFiles(t, "requirements")
	files[".antguard.yaml"] += "policy:\n  fail_severity: critical\n"
	r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitOK || len(rep.findingsOf(checkConfusion)) != 3 || rep.Policy.Status != policyWarn {
		t.Errorf("exit %d, %d findings, status %s", r.code, len(rep.findingsOf(checkConfusion)), rep.Policy.Status)
	}
}
