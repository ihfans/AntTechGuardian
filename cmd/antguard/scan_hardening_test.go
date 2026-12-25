// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cihardening"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// hardeningFiles reads fixtures of the engine, which its testdata/README.md
// describes, as the files of one project.
func hardeningFiles(t *testing.T, dirs ...string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, dir := range dirs {
		root := filepath.Join("..", "..", "internal", "engine", "cihardening", "testdata", dir)
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(root, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			name := path.Join(".github/workflows", dir+"-"+e.Name())
			if e.Name() == "action.yml" {
				name = path.Join("tools", dir, e.Name())
			}
			files[name] = string(data)
		}
	}
	return files
}

// TestScanHardening: high fails the scan, everything below only warns, and
// what was not checked is listed.
func TestScanHardening(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	for dir, want := range map[string]struct {
		rule    string
		level   domain.RiskLevel // the highest one
		action  domain.PolicyAction
		code    domain.ExitCode
		exclude bool
	}{
		"pinning":             {rule: cihardening.RuleUnpinned, level: domain.RiskMedium, action: domain.PolicyWarn},
		"checkout":            {rule: cihardening.RuleUntrustedCheckout, level: domain.RiskHigh, action: domain.PolicyFail, code: domain.ExitPolicyFail},
		"comment":             {rule: cihardening.RuleUntrustedCheckout, level: domain.RiskHigh, action: domain.PolicyFail, code: domain.ExitPolicyFail},
		"comment-safe":        {},
		"permissions":         {rule: cihardening.RulePermissions, level: domain.RiskMedium, action: domain.PolicyWarn},
		"injection":           {rule: cihardening.RuleInjection, level: domain.RiskHigh, action: domain.PolicyFail, code: domain.ExitPolicyFail},
		"checkout-safe":       {},
		"permissions-limited": {},
		"injection-safe":      {},
	} {
		t.Run(dir, func(t *testing.T) {
			files := hardeningFiles(t, dir)
			r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--allow-partial", "--output", "json")
			rep := decodeScan(t, r)
			if r.code != want.code {
				t.Errorf("exit %d, want %d; stderr: %s", r.code, want.code, r.stderr)
			}
			if got := rep.Hardening.Workflows + rep.Hardening.Actions; got != len(files) {
				t.Errorf("%d files examined, want %d", got, len(files))
			}
			fs := rep.findingsOf(checkHardening)
			if n := rep.Summary.ByCheck[checkHardening]; n == nil || *n != len(fs) {
				t.Errorf("by_check = %v", rep.Summary.ByCheck)
			}
			if want.rule == "" {
				if len(fs) != 0 {
					t.Errorf("findings = %+v", fs)
				}
				return
			}
			var top *scanFinding
			for i, f := range fs {
				if f.Kind != "rule" || !strings.HasPrefix(f.ID, "agf1-") || f.Risk.Model != cihardening.Model || len(f.Evidence) == 0 {
					t.Errorf("incomplete finding %+v", f)
				}
				if top == nil && f.RuleID == want.rule {
					top = fs[i]
				}
			}
			if top == nil || top.Risk.Level != want.level || top.Policy.Action != want.action {
				t.Errorf("first finding of %s: %+v", want.rule, top)
			}
			if strings.Contains(r.stdout, "vulnerable") {
				t.Error("a hardening finding is called a vulnerability")
			}
		})
	}
}

// TestScanHardeningNotChecked: without a database a clean result still says
// that nobody compared the actions with advisories, and always that nobody
// looked for impostor commits.
func TestScanHardeningNotChecked(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		".github/workflows/ci.yml": "on: push\npermissions: {}\njobs:\n  a:\n    steps:\n      - uses: acme/tool@" + testActionSHA + "\n",
	}, temprepo.Options{})
	noData := filepath.Join(t.TempDir(), "none.sqlite")
	rep := decodeScan(t, scanIn(t, dir, "scan", "--db-path", noData, "--output", "json"))
	var got []string
	for _, g := range rep.Hardening.NotChecked {
		if len(g.Locations) != 1 || g.Locations[0] != (scanLocation{Path: ".github/workflows/ci.yml", Line: 6}) {
			t.Errorf("%s: %+v", g.Reason, g.Locations)
		}
		got = append(got, g.RuleID+" "+g.Reason)
	}
	if want := []string{"AG-CI-001 impostor_commit", "AG-CI-002 advisories_not_compared"}; !slices.Equal(got, want) || len(rep.findingsOf(checkHardening)) != 0 {
		t.Errorf("not checked = %v, findings = %+v", got, rep.findingsOf(checkHardening))
	}
	// Without workflows there is nothing to count.
	rep = decodeScan(t, scanIn(t, temprepo.New(t, npmLock("7.6.0"), temprepo.Options{}), "scan", "--output", "json"))
	if rep.Summary.ByCheck[checkHardening] != nil || rep.Hardening.NotChecked == nil {
		t.Errorf("by_check = %v, %+v", rep.Summary.ByCheck, rep.Hardening)
	}
}

// TestScanHardeningPolicy: the threshold of the policy decides.
func TestScanHardeningPolicy(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	for _, tc := range []struct {
		dir, severity string
		code          domain.ExitCode
	}{
		{"injection", "critical", domain.ExitOK},
		{"injection", "high", domain.ExitPolicyFail},
		{"permissions", "medium", domain.ExitPolicyFail},
	} {
		files := hardeningFiles(t, tc.dir)
		files[".antguard.yaml"] = "policy:\n  fail_severity: " + tc.severity + "\n"
		if r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db); r.code != tc.code {
			t.Errorf("%s with %s: exit %d, want %d; %s", tc.dir, tc.severity, r.code, tc.code, r.stderr)
		}
	}
}

func TestScanHardeningTextGolden(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	dir := temprepo.New(t, hardeningFiles(t, "checkout", "comment", "injection", "injection-upstream", "permissions", "pinning"), temprepo.Options{})
	for _, lang := range []string{"en", "id"} {
		t.Run(lang, func(t *testing.T) {
			r := scanIn(t, dir, "scan", "--db-path", db, "--lang", lang, "--verbose")
			section := ""
			for _, para := range strings.Split(r.stdout, "\n\n") {
				if strings.Contains(para, "AG-CI-") {
					section += para + "\n"
				}
			}
			golden.AssertString(t, "scan_hardening."+lang+".txt", section)
		})
	}
}

// TestHardeningMessages: every value a finding or gap can have is explained.
func TestHardeningMessages(t *testing.T) {
	for _, lang := range []string{"en", "id"} {
		loc, err := i18n.New(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, keys := range []map[string]string{hardeningIssueKeys, hardeningPossibleKeys, hardeningReasonKeys, hardeningFixKeys, hardeningGapKeys} {
			for value, key := range keys {
				if s := loc.T(key, map[string]any{"Count": 1}); s == "" || s == key {
					t.Errorf("%s: no message for %s", lang, value)
				}
			}
		}
	}
}

// TestHardeningReadsAgain: a file that cannot be read a second time is a
// scan error, not a passed check.
func TestHardeningReadsAgain(t *testing.T) {
	const name = ".github/workflows/ci.yml"
	files := map[string]string{name: "on: push\npermissions: {}\n"}
	for how, change := range map[string]func(string) error{
		"removed": os.Remove,
		"broken":  func(p string) error { return os.WriteFile(p, []byte("jobs: ["), 0o600) },
		"link outside": func(p string) error {
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(t.TempDir(), "x"), p)
		},
	} {
		dir := temprepo.New(t, files, temprepo.Options{})
		loc, err := i18n.New("en")
		if err != nil {
			t.Fatal(err)
		}
		a := &app{loc: loc}
		if err := change(filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			if how == "link outside" {
				continue // not allowed on this machine
			}
			t.Fatal(err)
		}
		g, err := graph.Build()
		if err != nil {
			t.Fatal(err)
		}
		res := &scanner.Result{Graph: g}
		res.Coverage.Files = []domain.FileCoverage{{Path: name, Ecosystem: domain.EcosystemGitHubActions, Status: domain.FileScanned}}
		_, err = a.checkHardening(context.Background(), dir, res, &matchOutcome{}, time.Now())
		if err == nil || exitcode.FromError(err) != domain.ExitIncomplete {
			t.Errorf("%s: %v", how, err)
		}
	}
}

// TestScanHardeningTooComplex: a file that is not judged completely is a
// scan error in both languages, also with --allow-partial.
func TestScanHardeningTooComplex(t *testing.T) {
	expr := func(s string) string { return strings.Repeat("${{ "+s+" }}", 3000) }
	dir := temprepo.New(t, map[string]string{
		".github/workflows/ci.yml": "on: issues\npermissions: {}\nenv: {A: '" + expr("github.event.issue.title") + "'}\njobs:\n  a:\n    env: {B: '" + expr("env.A") +
			"'}\n    steps:\n      - run: echo ${{ env.B }}\n",
	}, temprepo.Options{})
	for lang, want := range map[string]string{"en": "too complex to check", "id": "terlalu rumit untuk diperiksa"} {
		r := scanIn(t, dir, "scan", "--allow-partial", "--lang", lang)
		if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, want) {
			t.Errorf("%s: exit %d; stderr: %s", lang, r.code, r.stderr)
		}
	}
}

// TestScanHardeningLockfile: actions whose commit is locked are not
// reported; a lockfile that is not understood changes nothing and is listed.
func TestScanHardeningLockfile(t *testing.T) {
	const pin = "acme/tool@v1"
	files := map[string]string{
		"sub/.github/workflows/ci.yml": "on: push\npermissions: {}\njobs:\n  a:\n    steps:\n      - uses: " + pin + "\n",
	}
	lock := "version: v0.0.3\nworkflows: {.github/workflows/ci.yml: [" + pin + "]}\ndependencies: {" + pin + ": {ref: v1, commit: sha1-" + testActionSHA + ", owner_id: 1, repo_id: 2}}\n"
	for name, tc := range map[string]struct {
		lock          string
		findings, gap int
	}{
		"none": {"", 1, 0}, "locked": {lock, 0, 0}, "other version": {strings.Replace(lock, "0.3", "0.9", 1), 1, 1}, "broken": {"{", 1, 1},
	} {
		if tc.lock != "" {
			files["sub/.github/workflows/actions.lock"] = tc.lock
		}
		rep := decodeScan(t, scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--output", "json"))
		gaps := 0
		for _, g := range rep.Hardening.NotChecked {
			if g.Reason == cihardening.GapLock && g.Locations[0].Path == "sub/.github/workflows/actions.lock" {
				gaps++
			}
		}
		if n := len(rep.findingsOf(checkHardening)); n != tc.findings || gaps != tc.gap {
			t.Errorf("%s: %d findings and %d gaps, want %d and %d", name, n, gaps, tc.findings, tc.gap)
		}
		delete(files, "sub/.github/workflows/actions.lock")
	}
}

// TestScanHardeningAdvisories: actions with an advisory and no known version
// are listed for AG-CI-002 and do not change the exit code; affected
// versions are findings of vulnerability matching only.
func TestScanHardeningAdvisories(t *testing.T) {
	setClock(t, textNow)
	dir, db := actionsProject(t)
	rep := decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--output", "json"))
	got := map[string]int{}
	for _, g := range rep.Hardening.NotChecked {
		if g.RuleID == cihardening.RuleAdvisory {
			got[g.Reason] = len(g.Locations)
		}
	}
	if len(got) != 1 || got[cihardening.GapAdvisoryVersion] != len(rep.NotChecked) || len(rep.NotChecked) != 4 {
		t.Errorf("AG-CI-002 lists %v, the report %d actions", got, len(rep.NotChecked))
	}
	for _, f := range rep.findingsOf(checkHardening) {
		if f.RuleID == cihardening.RuleAdvisory || f.Policy.Action == domain.PolicyFail {
			t.Errorf("finding %+v", f)
		}
	}
}

// TestScanHardeningExcluded: the rules do not look at excluded files, and
// an excluded lockfile vouches for nothing.
func TestScanHardeningExcluded(t *testing.T) {
	setClock(t, textNow)
	const wf = "on: issues\njobs:\n  a:\n    steps:\n      - uses: acme/tool@v1\n      - run: echo ${{ github.event.issue.title }}\n"
	lock := "version: v0.0.3\nworkflows: {.github/workflows/b.yml: [acme/tool@v1]}\ndependencies: {acme/tool@v1: {ref: v1, commit: sha1-" + testActionSHA + ", owner_id: 1, repo_id: 2}}\n"
	files := map[string]string{".github/workflows/a.yml": wf, ".github/workflows/b.yml": wf, ".github/workflows/actions.lock": lock}
	pinned := func(exclude string) (rules map[string]int, workflows int) {
		files[".antguard.yaml"] = "scope:\n  exclude:\n    - path: " + exclude + "\n      reason: test\n      expires: 2027-01-05\n"
		rep := decodeScan(t, scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--output", "json"))
		rules = map[string]int{}
		for _, f := range rep.findingsOf(checkHardening) {
			rules[f.RuleID+" "+path.Base(f.Location.Path)]++
		}
		return rules, rep.Hardening.Workflows
	}
	if got, n := pinned(".github/workflows/a.yml"); n != 1 || got["AG-CI-005 a.yml"] != 0 || got["AG-CI-005 b.yml"] != 1 || got["AG-CI-001 b.yml"] != 0 {
		t.Errorf("without a.yml: %d workflows, %v", n, got)
	}
	if got, n := pinned(".github/workflows/actions.lock"); n != 2 || got["AG-CI-001 b.yml"] != 1 {
		t.Errorf("without the lockfile: %d workflows, %v", n, got)
	}
}
