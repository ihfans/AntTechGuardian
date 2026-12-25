// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// fakeNPM is a registry that answers with the given publication times and
// records the paths it was asked for.
type fakeNPM struct {
	mu    sync.Mutex
	paths []string
	times map[string]map[string]time.Time
}

func newFakeNPM(t *testing.T, times map[string]map[string]time.Time) *fakeNPM {
	t.Helper()
	f := &fakeNPM{times: times}
	srv := httptest.NewServer(f)
	oldURL, oldBackoff := npmRegistryURL, osvRetryBackoff
	npmRegistryURL, osvRetryBackoff = srv.URL, time.Millisecond
	t.Cleanup(func() {
		npmRegistryURL, osvRetryBackoff = oldURL, oldBackoff
		srv.Close()
	})
	return f
}

func (f *fakeNPM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, _ := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), "/"))
	f.mu.Lock()
	f.paths = append(f.paths, name)
	times, ok := f.times[name]
	f.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	var entries []string
	for v, at := range times {
		entries = append(entries, fmt.Sprintf("%q: %q", v, at.UTC().Format(time.RFC3339)))
	}
	fmt.Fprintf(w, `{"name": %q, "time": {%s}}`, name, strings.Join(entries, ","))
}

// asked returns the names since the last call.
func (f *fakeNPM) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := slices.Clone(f.paths)
	slices.Sort(out)
	f.paths = nil
	return out
}

// lookupProject has a new, an old and a missing public package, and four
// names that must stay private.
func lookupProject(t *testing.T) string {
	entry := func(name, version, resolved string) string {
		if resolved != "" {
			resolved = fmt.Sprintf(`, "resolved": %q`, resolved)
		}
		return fmt.Sprintf(`"node_modules/%s": {"version": %q%s, "integrity": "sha512-AAAA"}`, name, version, resolved)
	}
	public := func(name string) string {
		return "https://registry.npmjs.org/" + name + "/-/" + path.Base(name) + "-1.0.0.tgz"
	}
	names := []string{"new", "old", "gone", "@acme/tool", "@corp/tool", "elsewhere", "unsaid"}
	var deps []string
	for _, n := range names {
		deps = append(deps, fmt.Sprintf("%q: \"1.0.0\"", n))
	}
	d := strings.Join(deps, ", ")
	return temprepo.New(t, map[string]string{
		".antguard.yaml": "internal_packages: {npm: ['@acme']}\n",
		".npmrc":         "@corp:registry=https://npm.example.invalid/\n",
		"package.json":   `{"name": "demo", "version": "1.0.0", "dependencies": {` + d + `}}`,
		"package-lock.json": `{"name": "demo", "version": "1.0.0", "lockfileVersion": 3, "packages": {"": {"name": "demo", "version": "1.0.0", "dependencies": {` + d + `}}, ` +
			strings.Join([]string{
				entry("new", "1.0.0", public("new")), entry("old", "1.0.0", public("old")), entry("gone", "1.0.0", public("gone")),
				entry("@acme/tool", "1.0.0", public("@acme/tool")), entry("@corp/tool", "1.0.0", public("@corp/tool")),
				entry("elsewhere", "1.0.0", "https://npm.example.invalid/elsewhere/-/elsewhere-1.0.0.tgz"), entry("unsaid", "1.0.0", ""),
			}, ", ") + `}}`,
	}, temprepo.Options{})
}

func lookupTimes() map[string]map[string]time.Time {
	return map[string]map[string]time.Time{
		"new": {"1.0.0": textNow.Add(-24 * time.Hour)},
		"old": {"1.0.0": textNow.Add(-1000 * time.Hour)},
	}
}

// TestScanRegistryLookup: only names that are known to be public leave the
// machine, and only when the user asks for it.
func TestScanRegistryLookup(t *testing.T) {
	setClock(t, textNow)
	f := newFakeNPM(t, lookupTimes())
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems)
	dir := lookupProject(t)

	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if n := f.asked(); len(n) != 0 || rep.Cooldown.RegistryLookup != nil || rep.Cooldown.Summary.NotChecked != 7 {
		t.Fatalf("off by default: asked %v, %+v", n, rep.Cooldown)
	}

	r = scanIn(t, dir, "scan", "--db-path", db, "--output", "json", "--registry-lookup")
	rep = decodeScan(t, r)
	if n := f.asked(); !slices.Equal(n, []string{"gone", "new", "old"}) {
		t.Errorf("the registry was told %v", n)
	}
	if want := (scanCooldownSummary{Violations: 1, Older: 1, NotChecked: 5}); rep.Cooldown.Summary != want || r.code != domain.ExitPolicyFail {
		t.Errorf("exit %d, summary %+v", r.code, rep.Cooldown.Summary)
	}
	if want := (scanRegistryLookup{Registry: "registry.npmjs.org", Sent: 3, Withheld: 4}); rep.Cooldown.RegistryLookup == nil || *rep.Cooldown.RegistryLookup != want {
		t.Errorf("lookup = %+v", rep.Cooldown.RegistryLookup)
	}
	got := map[string]string{}
	for _, n := range rep.Cooldown.NotChecked {
		got[n.Name] = n.Reason
	}
	for name, want := range map[string]string{
		"gone": "not_in_registry", "@acme/tool": "internal_package", "@corp/tool": "other_registry",
		"elsewhere": "other_registry", "unsaid": "registry_not_recorded",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
	ev := rep.findingsOf(checkCooldown)[0].Evidence[0]
	if ev.Source != "registry.npmjs.org" || ev.Facts["published"] != textNow.Add(-24*time.Hour).Format(time.RFC3339) || ev.Facts["index_from"] != "" {
		t.Errorf("evidence = %+v", ev)
	}

	// The environment turns it on too. What is known is not asked again.
	for _, lang := range []string{"en", "id"} {
		r = execIn(t, t.Context(), dir, []string{"ANTGUARD_REGISTRY_LOOKUP=1"}, "--lang", lang, "scan", "--db-path", db)
		if n := f.asked(); !slices.Equal(n, []string{"gone"}) {
			t.Errorf("second scan: the registry was told %v", n)
		}
		golden.AssertString(t, "scan_lookup."+lang+".txt", r.stdout)
	}
}

// TestScanRegistryLookupRefused: neither the project nor another command can
// cause a request, and air-gapped mode forbids it.
func TestScanRegistryLookupRefused(t *testing.T) {
	setClock(t, textNow)
	f := newFakeNPM(t, lookupTimes())
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	on := "ANTGUARD_REGISTRY_LOOKUP=1"

	files := withFile(npmLock("7.5.1"), ".antguard.yaml", "registry_lookup: true\n")
	dir := temprepo.New(t, files, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--db-path", db)
	if !strings.Contains(r.stderr, "registry_lookup is ignored") || strings.Contains(r.stdout, "Registry lookup") {
		t.Errorf("file: %s\n%s", r.stderr, r.stdout)
	}
	for _, args := range [][]string{{"explain", "GHSA-c2qf-rxjj-qqgw", "--db-path", db}, {"why", "semver"}, {"db", "status", "--db-path", db}} {
		execIn(t, t.Context(), dir, []string{on}, args...)
	}
	for name, env := range map[string][]string{
		"air-gapped": {on, "ANTGUARD_DB_MODE=airgapped", "ANTGUARD_DB_MAX_AGE=7d"},
		"no value":   {"ANTGUARD_REGISTRY_LOOKUP=maybe"},
	} {
		if r := execIn(t, t.Context(), dir, env, "scan", "--db-path", db); r.code != domain.ExitUsage {
			t.Errorf("%s: exit %d, %s", name, r.code, r.stderr)
		}
	}
	execIn(t, t.Context(), dir, []string{on, "ANTGUARD_MINIMUM_RELEASE_AGE=0"}, "scan", "--db-path", db)
	if n := f.asked(); len(n) != 0 {
		t.Errorf("the registry was told %v", n)
	}
}

// TestScanRegistryLookupFailure: without an answer nothing passes.
func TestScanRegistryLookupFailure(t *testing.T) {
	setClock(t, textNow)
	newFakeNPM(t, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer srv.Close()
	npmRegistryURL = srv.URL
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems)
	rep := decodeScan(t, scanIn(t, lookupProject(t), "scan", "--db-path", db, "--output", "json", "--registry-lookup"))
	if s := rep.Cooldown.Summary; s.Older != 0 || s.NotChecked != 7 || rep.Cooldown.RegistryLookup.Failed != 3 {
		t.Errorf("summary %+v, lookup %+v", s, rep.Cooldown.RegistryLookup)
	}
	if !slices.ContainsFunc(rep.Cooldown.NotCheckedCounts, func(c scanCooldownCount) bool { return c.Reason == "lookup_failed" && c.Count == 3 }) {
		t.Errorf("counts %+v", rep.Cooldown.NotCheckedCounts)
	}
}
