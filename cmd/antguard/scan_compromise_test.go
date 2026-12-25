// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/compromise"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/gitfixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

var incidentNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// incidentDB holds real malicious package records with their source JSON;
// see the README next to them.
func incidentDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), storage.FileName)
	st, err := storage.Open(context.Background(), path, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fetched := incidentNow.Add(-time.Hour)
	err = st.Update(context.Background(), func(tx *storage.Tx) error {
		for _, e := range testEcosystems {
			if err := tx.SetSourceFreshness(context.Background(), storage.SourceFreshness{
				Source: dbupdate.SourcePrefix + string(e), FetchedAt: fetched, Origin: "test",
			}); err != nil {
				return err
			}
		}
		for _, id := range []string{"MAL-2025-47141", "MAL-2026-17319", "MAL-2026-22022", "MAL-2025-731"} {
			raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "engine", "compromise", "testdata", "osv", id+".json"))
			if err != nil {
				return err
			}
			n, err := osv.Normalize(raw, osv.Provenance{URL: "https://osv.dev/" + id, FetchedAt: fetched})
			if err != nil {
				return err
			}
			if err := tx.PutAdvisory(context.Background(), n.Advisory, raw); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func npmLockOf(packages map[string]string) string {
	entries := map[string]any{"": map[string]any{"name": "app", "dependencies": packages}}
	for name, version := range packages {
		base := name[strings.LastIndexByte(name, '/')+1:]
		entries["node_modules/"+name] = map[string]any{
			"version": version, "integrity": testIntegrity,
			"resolved": "https://registry.npmjs.org/" + name + "/-/" + base + "-" + version + ".tgz",
		}
	}
	b, err := json.Marshal(map[string]any{"name": "app", "lockfileVersion": 3, "packages": entries})
	if err != nil {
		panic(err)
	}
	return string(b)
}

// incidentRepo is a project that installed three malicious packages, two of
// them committed.
func incidentRepo(t *testing.T) string {
	t.Helper()
	before := map[string]string{"package-lock.json": npmLockOf(map[string]string{"@ctrl/tinycolor": "4.1.0"})}
	after := map[string]string{
		"package-lock.json": npmLockOf(map[string]string{"@ctrl/tinycolor": "4.1.1", "abha": "3.9.0"}),
		"Jenkinsfile":       "synthetic",
	}
	now := map[string]string{
		"package-lock.json": npmLockOf(map[string]string{"@ctrl/tinycolor": "4.1.1", "abha": "3.9.0", "create-shopnex-app": "3.56.5"}),
		"Jenkinsfile":       "synthetic",
		// Only the name is that of the real incident.
		"tools/.github/workflows/shai-hulud-workflow.yml": "# synthetic\n",
	}
	dir := temprepo.New(t, now, temprepo.Options{})
	r := gitfixture.Init(t, dir)
	first := r.Commit(time.Date(2025, 9, 1, 8, 0, 0, 0, time.UTC), before)
	r.Commit(time.Date(2025, 9, 15, 20, 0, 0, 0, time.UTC), after, first)
	return dir
}

func compromiseSection(t *testing.T, out string) string {
	t.Helper()
	for _, h := range []string{"What to do about", "Yang harus dilakukan"} {
		if i := strings.Index(out, h); i >= 0 {
			// The section ends at the next line that is not indented.
			lines := strings.SplitAfter(out[i:], "\n")
			n := 1
			for n < len(lines) && (lines[n] == "\n" || strings.HasPrefix(lines[n], "  ")) {
				n++
			}
			return strings.TrimRight(strings.Join(lines[:n], ""), "\n") + "\n"
		}
	}
	t.Fatalf("no guidance:\n%s", out)
	return ""
}

func TestCompromiseGolden(t *testing.T) {
	setClock(t, incidentNow)
	db, dir := incidentDB(t), incidentRepo(t)
	for _, lang := range []string{"en", "id"} {
		r := scanIn(t, dir, "scan", "--db-path", db, "--lang", lang, "--allow-partial")
		if r.code != domain.ExitPolicyFail {
			t.Errorf("scan %s: exit %d\n%s", lang, r.code, r.stderr)
		}
		golden.AssertString(t, "scan_compromise."+lang+".txt", compromiseSection(t, r.stdout))
		r = scanIn(t, dir, "explain", "MAL-2025-47141", "--db-path", db, "--lang", lang)
		golden.AssertString(t, "explain_compromise."+lang+".txt", compromiseSection(t, r.stdout))
	}
}

func TestCompromiseJSON(t *testing.T) {
	setClock(t, incidentNow)
	db, dir := incidentDB(t), incidentRepo(t)
	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	c := rep.Compromise
	if c == nil || len(c.Guides) != 3 || c.RemovalIsEnough || c.ResponseURL == "" || c.Error != "" || c.Search.Status != searchComplete {
		t.Fatalf("compromise = %+v", c)
	}
	byName := map[string]scanGuide{}
	for _, g := range c.Guides {
		byName[g.Package.Name] = g
		if len(g.FindingIDs) != 1 || !slices.ContainsFunc(rep.Findings, func(f scanFinding) bool { return f.ID == g.FindingIDs[0] }) {
			t.Errorf("%s: finding ids %v", g.Package.Name, g.FindingIDs)
		}
	}
	tiny := byName["@ctrl/tinycolor"]
	if e := tiny.Lockfiles[0]; e.Status != compromise.HistoryKnown || e.Introduced.CommittedAt.Format(time.DateOnly) != "2025-09-15" || e.LockfileAdded {
		t.Errorf("exposure = %+v", e)
	}
	if m := tiny.Indicators.Matches; len(m) != 1 || m[0].Indicator.Basis != compromise.BasisReport || !strings.HasPrefix(m[0].Indicator.Source, "https://") {
		t.Errorf("matches = %+v", m)
	}
	if g := byName["abha"]; g.Secrets.Basis != basisGeneral || len(g.Secrets.Items) != 0 || len(c.GeneralSecrets) == 0 {
		t.Errorf("secrets without details = %+v", g.Secrets)
	}
	if g := byName["create-shopnex-app"]; g.Lockfiles[0].Status != compromise.HistoryUnknown || g.Lockfiles[0].Reason != compromise.ReasonUncommitted ||
		g.Secrets.Basis != basisText || g.Secrets.Items[0].Kind != compromise.SecretNPM {
		t.Errorf("guide = %+v", g)
	}

	// Other findings have no such section.
	r = scanIn(t, temprepo.New(t, npmLock("7.5.1"), temprepo.Options{}), "scan", "--output", "json",
		"--db-path", newTestDB(t, incidentNow, testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw")))
	if rep := decodeScan(t, r); len(rep.Findings) != 1 || rep.Compromise != nil {
		t.Errorf("findings %d, compromise %+v", len(rep.Findings), rep.Compromise)
	}
}

// TestCompromiseNeverHidesTheFinding: whatever is wrong with the
// repository, the malicious package fails the scan.
func TestCompromiseNeverHidesTheFinding(t *testing.T) {
	setClock(t, incidentNow)
	db := incidentDB(t)
	files := map[string]string{"package-lock.json": npmLockOf(map[string]string{"abha": "3.9.0"})}
	for name, damage := range map[string]func(r *gitfixture.Repo){
		"no head": func(r *gitfixture.Repo) { r.Write("HEAD", "") },
		"bad index": func(r *gitfixture.Repo) {
			r.Write("objects/pack/pack-x.idx", "x")
			r.Write("objects/pack/pack-x.pack", "x")
		},
		"missing":       func(r *gitfixture.Repo) { r.Write("refs/heads/main", strings.Repeat("ab", 20)) },
		"damaged":       func(r *gitfixture.Repo) { h := r.Commit(incidentNow, files); r.Write("objects/"+h[:2]+"/"+h[2:], "x") },
		"bad shallow":   func(r *gitfixture.Repo) { r.Commit(incidentNow, files); r.Write("shallow", "x") },
		"not a git dir": func(r *gitfixture.Repo) { _ = os.RemoveAll(filepath.Join(r.Dir, ".git", "refs")) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := temprepo.New(t, files, temprepo.Options{})
			damage(gitfixture.Init(t, dir))
			r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
			rep := decodeScan(t, r)
			if r.code != domain.ExitPolicyFail || rep.Summary.Malicious == nil || *rep.Summary.Malicious != 1 || rep.Compromise == nil {
				t.Fatalf("exit %d, summary %+v", r.code, rep.Summary)
			}
			if e := rep.Compromise.Guides[0].Lockfiles[0]; e.Status != compromise.HistoryUnknown || e.Reason == "" || e.Introduced != nil {
				t.Errorf("exposure = %+v", e)
			}
			if text := scanIn(t, dir, "scan", "--db-path", db).stdout; !strings.Contains(text, "since: unknown (") {
				t.Errorf("text:\n%s", text)
			}
		})
	}
}

// TestExplainMaliciousPackageThatIsGone: the guidance matters most after
// the package was removed.
func TestExplainMaliciousPackageThatIsGone(t *testing.T) {
	setClock(t, incidentNow)
	db := incidentDB(t)
	files := npmLock("7.5.2")
	files[".github/workflows/ci-health-check.yml"] = "# synthetic\n"
	dir := temprepo.New(t, files, temprepo.Options{})
	r := scanIn(t, dir, "explain", "MAL-2026-17319", "--db-path", db, "--output", "json")
	var rep explainReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Status != explainAbsent || rep.Compromise == nil || len(rep.Compromise.Guides) != 1 {
		t.Fatalf("status %s, compromise %+v", rep.Status, rep.Compromise)
	}
	g := rep.Compromise.Guides[0]
	if g.Package != nil || len(g.Lockfiles) != 0 || len(g.Indicators.Matches) != 1 || g.Indicators.Matches[0].Indicator.Basis != compromise.BasisText {
		t.Errorf("guide = %+v", g)
	}
	if text := scanIn(t, dir, "explain", "MAL-2026-17319", "--db-path", db).stdout; !strings.Contains(text, "if it was ever installed") {
		t.Errorf("text:\n%s", text)
	}
}

// TestInstalledCopies: the installed copies and the hash in the lockfile are
// shown with the guidance. They are information: the exit code is that of the
// finding.
func TestInstalledCopies(t *testing.T) {
	setClock(t, incidentNow)
	db := incidentDB(t)
	// The hash that MAL-2026-22022 records for the package file.
	const recorded = "sha512-diATWF7pM3++R7xyv+aGssZYQRu8bDb04gSDVMjlUe+9IwShZt3pEsyc5xiI+Gk7Yt8TStz3lG9+3DMCJ3A7rQ=="
	const name, version = "create-shopnex-app", "3.56.5"
	lock := strings.Replace(npmLockOf(map[string]string{name: version}), testIntegrity, recorded, 1)
	// Placeholders: a name and a version, nothing that could run.
	installed := func(v string) string { return `{"name":"` + name + `","version":"` + v + `"}` }
	dir := temprepo.New(t, map[string]string{
		"package-lock.json":                                lock,
		"node_modules/" + name + "/package.json":           installed(version),
		"web/node_modules/" + name + "/package.json":       installed("3.0.0"),
		"node_modules/other/package.json":                  `{"name":"` + name + `",`,
		"api/node_modules/.pnpm/x/node_modules/y/index.js": "",
	}, temprepo.Options{})

	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitPolicyFail || len(rep.Findings) != 1 || rep.Compromise == nil {
		t.Fatalf("exit %d, findings %+v", r.code, rep.Findings)
	}
	if s := rep.Compromise.InstalledSearch; s.Status != searchIncomplete || s.NodeModules != 4 || s.Unread != 1 || len(s.UnreadPaths) != 1 {
		t.Errorf("search %+v", s)
	}
	g := rep.Compromise.Guides[0]
	if c := g.Installed.Copies; !g.Installed.Searched || len(c) != 2 || c[0].Status != compromise.CopyMalicious || c[0].Advisory != "MAL-2026-22022" ||
		c[1].Status != compromise.CopyOther {
		t.Errorf("copies %+v", c)
	}
	if a := g.Archives; len(a) != 1 || a[0].Status != compromise.ArchiveSame || a[0].File != name+"-"+version+".tgz" {
		t.Errorf("archives %+v", a)
	}
	for _, lang := range []string{"en", "id"} {
		golden.AssertString(t, "scan_installed."+lang+".txt", compromiseSection(t, scanIn(t, dir, "scan", "--db-path", db, "--lang", lang).stdout))
		golden.AssertString(t, "explain_installed."+lang+".txt",
			compromiseSection(t, scanIn(t, dir, "explain", "MAL-2026-22022", "--db-path", db, "--lang", lang).stdout))
	}

	// The copy stays after the package was removed from the lockfile.
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(npmLockOf(map[string]string{"ok": "1.0.0"})), 0o600); err != nil {
		t.Fatal(err)
	}
	text := scanIn(t, dir, "explain", "MAL-2026-22022", "--db-path", db).stdout
	if !strings.Contains(text, "but an installed copy was found") || !strings.Contains(text, "node_modules/"+name+": version "+version+", listed in MAL-2026-22022") {
		t.Errorf("text:\n%s", text)
	}
}

// TestCompromiseMessages: every value the engine can report has a message.
func TestCompromiseMessages(t *testing.T) {
	for _, k := range compromise.GeneralSecrets {
		if secretKeys[k] == "" {
			t.Errorf("secret %s has no message", k)
		}
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "locales", "en", "compromise.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, keys := range []map[string]string{secretKeys, behaviorKeys, environmentKeys, historyReasonKeys, matchBasisKeys, unreadKeys, archiveKeys} {
		for v, key := range keys {
			if !strings.Contains(string(data), "\n"+key+" = ") {
				t.Errorf("%s: message %s is missing", v, key)
			}
		}
	}
}

// TestCompromiseEscapesUntrustedText: file names and advisory text cannot
// write control characters to the terminal.
func TestCompromiseEscapesUntrustedText(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not allow such file names")
	}
	setClock(t, incidentNow)
	path := filepath.Join(t.TempDir(), storage.FileName)
	st, err := storage.Open(context.Background(), path, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"schema_version": "1.7.4", "id": "MAL-2026-1", "modified": "2026-12-01T00:00:00Z", "published": "2026-12-01T00:00:00Z",
		"details": "It steals npm tokens \x1b[2J\u202e from Shai-Hulud victims.",
		"affected": []any{map[string]any{
			"package":  map[string]any{"ecosystem": "npm", "name": "abha"},
			"versions": []string{"3.9.0"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = st.Update(context.Background(), func(tx *storage.Tx) error {
		if err := tx.SetSourceFreshness(context.Background(), storage.SourceFreshness{
			Source: dbupdate.SourcePrefix + string(domain.EcosystemNPM), FetchedAt: incidentNow, Origin: "test",
		}); err != nil {
			return err
		}
		n, err := osv.Normalize(raw, osv.Provenance{URL: "https://osv.dev/MAL-2026-1", FetchedAt: incidentNow})
		if err != nil {
			return err
		}
		return tx.PutAdvisory(context.Background(), n.Advisory, raw)
	})
	if err := errors.Join(err, st.Close()); err != nil {
		t.Fatal(err)
	}
	dir := temprepo.New(t, map[string]string{
		"a\x1b[31m/package-lock.json":                         npmLockOf(map[string]string{"abha": "3.9.0"}),
		"a\x1b[31m/.github/workflows/shai-hulud-workflow.yml": "# synthetic\n",
	}, temprepo.Options{})
	for _, args := range [][]string{{"scan"}, {"explain", "MAL-2026-1"}} {
		for _, output := range []string{"text", "json"} {
			r := scanIn(t, dir, append(args, "--db-path", path, "--output", output)...)
			if !strings.Contains(r.stdout, "shai-hulud-workflow.yml") {
				t.Errorf("%v %s: no match shown:\n%s%s", args, output, r.stdout, r.stderr)
			}
			if strings.ContainsAny(r.stdout, "\x1b\u202e") {
				t.Errorf("%v %s: unescaped output %q", args, output, r.stdout)
			}
		}
	}
}
