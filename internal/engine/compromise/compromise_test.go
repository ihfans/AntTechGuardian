// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/archivehash"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/gitrepo"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/testutil/gitfixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"

	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/pypi"
)

var day = time.Date(2025, 9, 1, 12, 0, 0, 0, time.UTC)

func record(t testing.TB, id string) Record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "osv", id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := osv.Normalize(data, osv.Provenance{URL: "https://osv.dev/" + id, FetchedAt: day})
	if err != nil {
		t.Fatal(err)
	}
	return Record{Advisory: n.Advisory, Raw: data}
}

func npmPackage(t testing.TB, name, version string) *domain.Package {
	t.Helper()
	p, err := domain.NewPackage("pkg:npm/"+strings.Replace(name, "@", "%40", 1)+"@"+version, name, domain.ScopeProd, domain.RelationshipDirect)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func lock(version string) string {
	return fmt.Sprintf(`{"name":"app","lockfileVersion":3,"packages":{
"":{"name":"app","dependencies":{"@ctrl/tinycolor":"^4.0.0"}},
"node_modules/@ctrl/tinycolor":{"version":"%s","resolved":"https://registry.npmjs.org/@ctrl/tinycolor/-/tinycolor-%s.tgz"}}}`, version, version)
}

func files(version string) map[string]string {
	return map[string]string{"package-lock.json": lock(version), "README.md": version}
}

// exposure returns what is known about @ctrl/tinycolor 4.1.1 in the
// lockfile at rel below dir.
func exposure(t *testing.T, dir, rel string) Exposure {
	t.Helper()
	res, err := Build(t.Context(), dir, []Subject{{
		Package: npmPackage(t, "@ctrl/tinycolor", "4.1.1"), Lockfiles: []string{rel},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Guides[0].Exposure[0]
}

func TestExposure(t *testing.T) {
	const f = "package-lock.json"
	on := func(d int) time.Time { return day.AddDate(0, 0, d) }
	tests := []struct {
		name string
		// setup returns the commit that is expected to be reported.
		setup      func(r *gitfixture.Repo) string
		status     string
		reason     string
		incomplete string
		intros     int
		fileAdded  bool
	}{
		{"introduced by an update", func(r *gitfixture.Repo) string {
			a := r.Commit(on(0), files("4.1.0"))
			b := r.Commit(on(5), files("4.1.1"), a)
			r.Commit(on(9), map[string]string{f: lock("4.1.1"), "x": "y"}, b)
			return b
		}, HistoryKnown, "", "", 1, false},
		{"with the lockfile", func(r *gitfixture.Repo) string {
			a := r.Commit(on(0), map[string]string{"x": "y"})
			return r.Commit(on(5), files("4.1.1"), a)
		}, HistoryKnown, "", "", 1, true},
		{"in the first commit", func(r *gitfixture.Repo) string {
			return r.Commit(on(5), files("4.1.1"))
		}, HistoryKnown, "", "", 1, true},
		{"on a merged branch", func(r *gitfixture.Repo) string {
			a := r.Commit(on(0), files("4.1.0"))
			branch := r.Commit(on(3), files("4.1.1"), a)
			main := r.Commit(on(4), files("4.1.0"), a)
			r.Commit(on(9), files("4.1.1"), main, branch)
			return branch
		}, HistoryKnown, "", "", 1, false},
		{"removed and added again: the first time counts", func(r *gitfixture.Repo) string {
			a := r.Commit(on(0), files("4.1.0"))
			first := r.Commit(on(2), files("4.1.1"), a)
			c := r.Commit(on(3), files("4.1.0"), first)
			r.Commit(on(8), files("4.1.1"), c)
			return first
		}, HistoryKnown, "", "", 2, false},
		{"shallow clone", func(r *gitfixture.Repo) string {
			a := r.CommitTree(on(5), r.Tree(files("4.1.1")), strings.Repeat("ab", 20))
			r.Write("shallow", a+"\n")
			return a
		}, HistoryUnknown, ReasonShallow, ReasonShallow, 0, false},
		{"introduced inside a shallow clone", func(r *gitfixture.Repo) string {
			a := r.CommitTree(on(0), r.Tree(files("4.1.0")), strings.Repeat("ab", 20))
			r.Write("shallow", a+"\n")
			return r.Commit(on(5), files("4.1.1"), a)
		}, HistoryKnown, "", ReasonShallow, 1, false},
		{"missing parent", func(r *gitfixture.Repo) string {
			return r.CommitTree(on(5), r.Tree(files("4.1.1")), strings.Repeat("ab", 20))
		}, HistoryUnknown, ReasonMissing, ReasonMissing, 0, false},
		{"missing tree in between", func(r *gitfixture.Repo) string {
			a := r.CommitTree(on(0), strings.Repeat("cd", 20))
			return r.Commit(on(5), files("4.1.1"), a)
		}, HistoryUnknown, ReasonMissing, ReasonMissing, 0, false},
		{"unreadable older revision", func(r *gitfixture.Repo) string {
			a := r.Commit(on(0), map[string]string{f: "<<<<<<< 4.1.1"})
			return r.Commit(on(5), files("4.1.1"), a)
		}, HistoryUnknown, ReasonUnreadable, ReasonUnreadable, 0, false},
		{"not committed", func(r *gitfixture.Repo) string {
			r.Commit(on(0), files("4.1.0"))
			return ""
		}, HistoryUnknown, ReasonUncommitted, "", 0, false},
		{"not committed, but present before", func(r *gitfixture.Repo) string {
			a := r.Commit(on(0), files("4.1.1"))
			r.Commit(on(1), files("4.1.0"), a)
			return a
		}, HistoryUnknown, ReasonUncommitted, "", 0, false},
		{"untracked", func(r *gitfixture.Repo) string {
			r.Commit(on(0), map[string]string{"x": "y"})
			return ""
		}, HistoryUnknown, ReasonUntracked, "", 0, false},
		{"no commits", func(*gitfixture.Repo) string { return "" }, HistoryUnknown, ReasonNoCommits, "", 0, false},
		{"date before git", func(r *gitfixture.Repo) string {
			return r.Commit(time.Unix(0, 0), files("4.1.1"))
		}, HistoryUnknown, ReasonDate, "", 0, false},
		{"date in the future", func(r *gitfixture.Repo) string {
			return r.Commit(time.Now().AddDate(1, 0, 0), files("4.1.1"))
		}, HistoryUnknown, ReasonDate, "", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := temprepo.New(t, files("4.1.1"), temprepo.Options{})
			want := tt.setup(gitfixture.Init(t, dir))
			e := exposure(t, dir, f)
			if e.Status != tt.status || e.Reason != tt.reason || e.Incomplete != tt.incomplete ||
				e.Introductions != tt.intros || e.FileAdded != tt.fileAdded {
				t.Errorf("exposure = %+v", e)
			}
			ref := e.Introduced
			if tt.status == HistoryUnknown {
				if ref != nil {
					t.Errorf("an unknown date has an introducing commit: %+v", ref)
				}
				ref = e.Seen
			}
			got := ""
			if ref != nil {
				got = ref.Commit
			}
			if got != want {
				t.Errorf("commit = %s, want %s", got, want)
			}
		})
	}
}

func TestExposureOutsideOfARepository(t *testing.T) {
	dir := temprepo.New(t, files("4.1.1"), temprepo.Options{})
	if e := exposure(t, dir, "package-lock.json"); e.Status != HistoryUnknown || e.Reason != ReasonNoRepository {
		// The temporary directory itself may be inside a repository.
		if e.Reason != ReasonUntracked {
			t.Errorf("exposure = %+v", e)
		}
	}
}

// TestExposureNearestRepository: the scan target may be a directory of a
// repository, and may contain other repositories.
func TestExposureNearestRepository(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"app/package-lock.json": lock("4.1.1"), "app/inner/package-lock.json": lock("4.1.1"),
	}, temprepo.Options{})
	outer := gitfixture.Init(t, dir).Commit(day, map[string]string{"app/package-lock.json": lock("4.1.1")})
	if e := exposure(t, filepath.Join(dir, "app"), "package-lock.json"); e.Introduced == nil || e.Introduced.Commit != outer {
		t.Errorf("subdirectory: %+v", e)
	}
	inner := gitfixture.Init(t, filepath.Join(dir, "app", "inner")).Commit(day, files("4.1.1"))
	if e := exposure(t, dir, "app/inner/package-lock.json"); e.Introduced == nil || e.Introduced.Commit != inner {
		t.Errorf("inner repository: %+v", e)
	}
}

// TestRealGitClones checks a linked worktree, a submodule, a shallow clone and
// a partial history as the real git makes them.
func TestRealGitClones(t *testing.T) {
	if !temprepo.GitAvailable() {
		t.Skip("git is not installed")
	}
	src := temprepo.New(t, files("4.1.1"), temprepo.Options{})
	r := gitfixture.Init(t, src)
	a := r.Commit(day, files("4.1.0"))
	b := r.Commit(day.AddDate(0, 0, 1), files("4.1.1"), a)
	r.Commit(day.AddDate(0, 0, 2), map[string]string{"package-lock.json": lock("4.1.1")}, b)
	base := t.TempDir()
	for _, args := range [][]string{
		{"repack", "-adq"},
		{"worktree", "add", "-q", "--detach", filepath.Join(base, "worktree")},
		{"worktree", "add", "-q", "--detach", filepath.Join(base, "to-be-moved")},
		{"init", "-q", filepath.Join(base, "super")},
		{"-C", filepath.Join(base, "super"), "-c", "protocol.file.allow=always", "submodule", "add", "-q", src, "sub"},
		{"clone", "-q", "--no-local", ".", filepath.Join(base, "full")},
		{"clone", "-q", "--no-local", "--depth=1", ".", filepath.Join(base, "shallow")},
	} {
		if err := temprepo.Git(src, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Without "git worktree repair" the repository still names the old place.
	if err := os.Rename(filepath.Join(base, "to-be-moved"), filepath.Join(base, "moved")); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"full": "", "shallow": ReasonShallow, "worktree": "", "super/sub": "", "moved": ReasonGitFile,
	} {
		if e := exposure(t, filepath.Join(base, name), "package-lock.json"); e.Reason != want ||
			(want == "") != (e.Introduced != nil && e.Introduced.Commit == b) {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

// TestHostileRepository: nothing that git would run for this repository may
// run. Every hook of configuration that starts a program writes a marker.
func TestHostileRepository(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "executed")
	cmd := "touch " + filepath.ToSlash(marker)
	dir := temprepo.New(t, files("4.1.1"), temprepo.Options{})
	r := gitfixture.Init(t, dir)
	commit := r.Commit(day, map[string]string{
		"package-lock.json": lock("4.1.1"), ".gitattributes": "* diff=evil filter=evil textconv=evil\n",
	})
	r.Write("config", `[core]
	repositoryformatversion = 1
	fsmonitor = "`+cmd+`"
	pager = "`+cmd+`"
	sshCommand = "`+cmd+`"
	hooksPath = .git/hooks
	worktree = /
	alternateRefsCommand = "`+cmd+`"
[diff]
	external = "`+cmd+`"
[diff "evil"]
	textconv = "`+cmd+`"
	command = "`+cmd+`"
[filter "evil"]
	smudge = "`+cmd+`"
	process = "`+cmd+`"
[extensions]
	partialClone = origin
[remote "origin"]
	url = "ext::sh -c '`+cmd+`'"
	promisor = true
[include]
	path = /etc/passwd
`)
	r.Write("info/attributes", "* diff=evil filter=evil\n")
	for _, h := range []string{"post-checkout", "fsmonitor-watchman", "post-index-change", "reference-transaction"} {
		r.Write("hooks/"+h, "#!/bin/sh\n"+cmd+"\n")
		if err := os.Chmod(filepath.Join(dir, ".git", "hooks", h), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A replacement reference would make git show another history.
	r.Write("refs/replace/"+commit, strings.Repeat("ab", 20)+"\n")
	if e := exposure(t, dir, "package-lock.json"); e.Introduced == nil || e.Introduced.Commit != commit {
		t.Errorf("exposure = %+v", e)
	}
	// A missing object must not be fetched from the promisor remote.
	r.CommitTree(day, strings.Repeat("cd", 20), commit)
	if e := exposure(t, dir, "package-lock.json"); e.Reason != ReasonMissing {
		t.Errorf("missing object: %+v", e)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a command of the repository was executed")
	}
}

func TestCommitLimit(t *testing.T) {
	dir := temprepo.New(t, files("4.1.1"), temprepo.Options{})
	r := gitfixture.Init(t, dir)
	var tip []string
	for i := range 10 {
		tip = []string{r.Commit(day.AddDate(0, 0, i), map[string]string{"package-lock.json": lock("4.1.1"), "n": fmt.Sprint(i)}, tip...)}
	}
	e := &Exposure{}
	q := &query{path: "package-lock.json", out: []*Exposure{e}, targets: []target{{domain.EcosystemNPM, "@ctrl/tinycolor", "4.1.1"}}}
	if err := traceLimited(t, dir, q, 4); err != nil {
		t.Fatal(err)
	}
	if e.Status != HistoryUnknown || e.Reason != ReasonLimit || e.Examined != 4 || !e.Seen.Committed.Equal(day.AddDate(0, 0, 6)) {
		t.Errorf("exposure = %+v", e)
	}
}

func TestBuildCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dir := temprepo.New(t, files("4.1.1"), temprepo.Options{})
	if _, err := Build(ctx, dir, []Subject{{Package: npmPackage(t, "a", "1.0.0"), Lockfiles: []string{"package-lock.json"}}}, nil); err == nil {
		t.Error("a cancelled run returned a result")
	}
}

func kinds(list []Statement) []string {
	out := []string{}
	for _, s := range list {
		out = append(out, s.Kind)
	}
	slices.Sort(out)
	return out
}

// TestIncidentGuides builds the guidance from records of real incidents.
func TestIncidentGuides(t *testing.T) {
	tests := []struct {
		id        string
		secrets   []string
		behaviors []string
		hashes    int
		paths     []string
	}{
		{"MAL-2025-47141", []string{SecretAll}, []string{BehaviorPersists, BehaviorSpreads, BehaviorSteals}, 0,
			[]string{".github/workflows/discussion.yaml", ".github/workflows/formatter_[0-9]*.yml", ".github/workflows/shai-hulud-workflow.yml"}},
		{"MAL-2026-17319", []string{SecretGitHub}, []string{BehaviorPersists, BehaviorSteals}, 2,
			[]string{".github/workflows/ci-health-check.yml"}},
		{"MAL-2026-22022", []string{SecretNPM}, []string{}, 5, nil},
		{"MAL-2025-731", []string{}, []string{}, 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			rec := record(t, tt.id)
			res, err := Build(t.Context(), t.TempDir(), []Subject{{Records: []Record{rec}}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			g := res.Guides[0]
			if got := kinds(g.Secrets); !slices.Equal(got, tt.secrets) {
				t.Errorf("secrets = %v, want %v", got, tt.secrets)
			}
			if got := kinds(g.Behaviors); !slices.Equal(got, tt.behaviors) {
				t.Errorf("behaviors = %v, want %v", got, tt.behaviors)
			}
			var paths []string
			hashes := 0
			for _, i := range g.Indicators {
				if i.Type == IndicatorHash {
					hashes++
					// Never report a hash that is not in the record.
					if !strings.Contains(string(rec.Raw), i.Digest) {
						if i.Algorithm != "sha512" {
							t.Errorf("hash %s is not in the record", i.Digest)
						}
					}
				} else {
					paths = append(paths, i.Path)
				}
			}
			if hashes != tt.hashes || !slices.Equal(paths, tt.paths) {
				t.Errorf("hashes = %d, paths = %v; want %d, %v", hashes, paths, tt.hashes, tt.paths)
			}
			if g.Unread || len(g.Matches) != 0 {
				t.Errorf("unread %v, matches %v", g.Unread, g.Matches)
			}
			text := strings.Join(strings.Fields(rec.Advisory.Summary+" "+rec.Advisory.Details), " ")
			for _, s := range append(g.Secrets, g.Behaviors...) {
				for part := range strings.SplitSeq(s.Excerpt, "...") {
					if !strings.Contains(text, strings.Join(strings.Fields(part), " ")) {
						t.Errorf("excerpt %q is not in the advisory", s.Excerpt)
					}
				}
			}
		})
	}
}

// synthetic returns an invented record with iocs as published by OpenSSF.
func synthetic(details, iocs, affected string) Record {
	raw := `{"id":"MAL-0000-0001","database_specific":{"iocs":` + iocs + `},
		"affected":[{"package":{"ecosystem":"npm","name":"a"},"database_specific":` + affected + `}]}`
	return Record{Raw: []byte(raw), Advisory: &domain.Advisory{ID: "MAL-0000-0001", Details: details,
		Affected: []domain.Affected{{Ecosystem: domain.EcosystemNPM, Name: "a"}}}}
}

func TestIndicatorSearch(t *testing.T) {
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	dir := temprepo.New(t, map[string]string{
		"node_modules/a/setup.js":         "synthetic payload",
		"renamed.txt":                     "synthetic evidence",
		"vendor/a-1.0.0.tgz":              "synthetic archive",
		"not-an-archive.txt":              "synthetic archive",
		"text.bin":                        "synthetic text hash",
		"empty.txt":                       "",
		".github/workflows/Planted.yml":   "on: push",
		".github/workflows/mentioned.yml": "on: push",
		".github/workflows/own.yml":       "on: push",
		"sub/planted.yml":                 "not a workflow",
		"index.js":                        "own file",
		"Dockerfile":                      "FROM scratch",
	}, temprepo.Options{})
	if err := os.Symlink(filepath.Join(dir, "renamed.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Logf("no symbolic links: %v", err)
	}
	rec := synthetic("It writes .github/workflows/mentioned.yml. Stage two: "+sum("synthetic text hash"),
		`{"files":[
			{"digests":{"sha256":"`+sum("synthetic payload")+`"},"paths":["package/setup.js"],"source":"PACKAGE_ARCHIVE"},
			{"digests":{"sha256":"`+sum("")+`"},"paths":["empty"],"source":"PACKAGE_ARCHIVE"},
			{"paths":["index.js"],"source":"PACKAGE_ARCHIVE"},
			{"paths":["planted.yml","installer","/tmp/x","~/.config/y","../../etc/passwd"],"source":"DROPPED"}],
			"domains":["example.invalid"],"urls":["https://example.invalid/a","https://example.invalid/b"]}`,
		`{"indicators":{"evidence_files":[{"path":"b.js","sha256":"`+strings.ToUpper(sum("synthetic evidence"))+`"}],
			"package_integrity":[{"filename":"a-1.0.0.tgz","hashes":{"blake2b_256":"00","sha256":"`+sum("synthetic archive")+`"}}]}}`)
	res, err := Build(t.Context(), dir, []Subject{{Package: npmPackage(t, "a", "1.0.0"), Records: []Record{rec}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := res.Guides[0]
	var got []string
	for _, m := range g.Matches {
		got = append(got, m.Path+" "+m.Indicator.Type+" "+m.Indicator.Basis)
	}
	slices.Sort(got)
	want := []string{
		".github/workflows/Planted.yml file_path advisory_data",
		".github/workflows/mentioned.yml file_path advisory_text",
		"node_modules/a/setup.js file_hash advisory_data",
		"renamed.txt file_hash advisory_data",
		"text.bin file_hash advisory_text",
		"vendor/a-1.0.0.tgz file_hash advisory_data",
	}
	if !slices.Equal(got, want) {
		t.Errorf("matches:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if e := g.Elsewhere; len(e.HostPaths) != 4 || e.Domains != 1 || e.URLs != 2 || e.IPs != 0 {
		t.Errorf("elsewhere = %+v", e)
	}
	if g.Unread || res.Search.Incomplete || len(res.Search.CI) != 3 || len(res.Search.Containers) != 1 {
		t.Errorf("unread %v, search %+v", g.Unread, res.Search)
	}

	// Fields of another package of the record do not apply.
	res, err = Build(t.Context(), dir, []Subject{{Package: npmPackage(t, "other", "1.0.0"), Records: []Record{rec}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range res.Guides[0].Indicators {
		if i.Digest == sum("synthetic evidence") {
			t.Error("an indicator of another package was used")
		}
	}
}

func TestUnexpectedRecordIsReported(t *testing.T) {
	for name, rec := range map[string]Record{
		"not stored":     {Advisory: &domain.Advisory{ID: "MAL-0000-0001"}},
		"not JSON":       {Advisory: &domain.Advisory{ID: "MAL-0000-0001"}, Raw: []byte("x")},
		"other layout":   synthetic("", `{"files":"x"}`, `{}`),
		"invalid digest": synthetic("", `{"hashes":["sha256:zz"]}`, `{}`),
		"other digest":   synthetic("", `{"files":[{"digests":{"crc":"00"}}]}`, `{}`),
	} {
		if c := collect([]Record{rec}, nil); !c.unread {
			t.Errorf("%s: not reported", name)
		}
	}
}

func TestStatements(t *testing.T) {
	tests := map[string][]string{
		"It reads ~/.npmrc and ~/.ssh/id_rsa.":                                  {SecretNPM, SecretSSH},
		"It steals AWS and GCP credentials.":                                    {SecretCloud},
		"The payload is hosted on AWS.":                                         {},
		"Results are sent to a Discord webhook.":                                {},
		"It steals Discord tokens and browser cookies.":                         {SecretBrowser, SecretChat},
		"It dumps process.env, including GITHUB_TOKEN.":                         {SecretEnv, SecretGitHub},
		"No access to ~/.ssh or ~/.npmrc was found.":                            {},
		"All secrets stored on that computer should be rotated.":                {SecretAll},
		"Reports go to the author's Telegram bot token.":                        {},
		"The files do not contain code that reads .npmrc or process.env.":       {},
		"It has a loader, no access to .npmrc, and no SSH keys.":                {},
		"It reads .npmrc without consent, there is no reason to read ~/.ssh.":   {SecretNPM, SecretSSH},
		"All keys are sorted.":                                                  {},
		"It tries to steal access tokens for npm, GitHub and others.":           {SecretGitHub, SecretNPM},
		"Drains the wallet when a seed phrase\nis entered on the page.":         {SecretWallet},
		"Uses kubeconfig files and Vault tokens. Also `.docker/config.json`.":   {SecretDocker, SecretKubernetes, SecretVault},
		"The package was compromised and malicious code added to every module.": {},
	}
	for text, want := range tests {
		slices.Sort(want)
		if got := kinds(applyRules(secretRules, "MAL-0000-0001", sentences(text))); !slices.Equal(got, want) {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}

func FuzzCollect(f *testing.F) {
	for _, id := range []string{"MAL-2025-47141", "MAL-2026-17319", "MAL-2026-22022"} {
		r := record(f, id)
		f.Add(r.Raw, r.Advisory.Details)
	}
	f.Fuzz(func(t *testing.T, raw []byte, details string) {
		rec := Record{Advisory: &domain.Advisory{ID: "MAL-0000-0001", Details: details}, Raw: raw}
		for _, i := range collect([]Record{rec}, nil).indicators {
			if _, ok := archivehash.New(i.Algorithm, i.Digest); i.Type == IndicatorHash && !ok {
				t.Errorf("invalid hash %+v", i)
			}
			if i.Type == IndicatorPath && (strings.HasPrefix(i.Path, "/") || strings.Contains(i.Path, "../")) {
				t.Errorf("path outside a repository: %+v", i)
			}
		}
		for _, s := range applyRules(append(slices.Clone(secretRules), behaviorRules...), "MAL-0000-0001", sentences(details)) {
			if len(s.Excerpt) > 8*maxExcerpt {
				t.Errorf("excerpt of %d bytes", len(s.Excerpt))
			}
			if _, err := json.Marshal(s.Excerpt); err != nil {
				t.Error(err)
			}
		}
	})
}

func traceLimited(t *testing.T, dir string, q *query, limit int) error {
	t.Helper()
	repo, err := gitrepo.Open(dir)
	if err != nil {
		return err
	}
	defer repo.Close()
	return trace(t.Context(), repo, []*query{q}, limit)
}

func TestHashesOfEmptyFilesAreNotIndicators(t *testing.T) {
	for algorithm, h := range newHash {
		digest := hex.EncodeToString(h().Sum(nil))
		if !archivehash.IsEmptyFile(digest) {
			t.Errorf("the %s hash of an empty file would match every empty file", algorithm)
		}
	}
}
