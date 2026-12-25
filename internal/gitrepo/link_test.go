// SPDX-License-Identifier: AGPL-3.0-or-later

package gitrepo

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil/gitfixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

func write(t *testing.T, content string, elem ...string) {
	t.Helper()
	p := filepath.Join(elem...)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Skip(err)
	}
}

// links is a repository with a linked worktree and a submodule, as git lays
// them out.
type links struct {
	base, main, worktree, sub string
	// gitdirs of the worktree and the submodule.
	worktreeDir, subDir string
	// what is checked out in each.
	mainHead, worktreeHead, subHead string
}

func newLinks(t *testing.T) links {
	t.Helper()
	base := t.TempDir()
	l := links{base: base, main: filepath.Join(base, "main"), worktree: filepath.Join(base, "wt")}
	l.sub = filepath.Join(l.main, "libs", "sub")
	l.worktreeDir = filepath.Join(l.main, ".git", "worktrees", "wt")
	l.subDir = filepath.Join(l.main, ".git", "modules", "libs", "sub")

	fx := gitfixture.Init(t, l.main)
	l.worktreeHead = fx.Commit(day, map[string]string{"a": "1"})
	fx.Write("refs/heads/feature", l.worktreeHead+"\n")
	l.mainHead = fx.Commit(day.AddDate(0, 0, 1), map[string]string{"a": "2"}, l.worktreeHead)
	fx.Write("worktrees/wt/HEAD", "ref: refs/heads/feature\n")
	fx.Write("worktrees/wt/commondir", "../..\n")
	fx.Write("worktrees/wt/gitdir", filepath.ToSlash(filepath.Join(l.worktree, ".git"))+"\n")
	write(t, "gitdir: "+filepath.ToSlash(l.worktreeDir)+"\n", l.worktree, ".git")

	other := filepath.Join(base, "other")
	sx := gitfixture.Init(t, other)
	l.subHead = sx.Commit(day, map[string]string{"b": "1"})
	if err := os.MkdirAll(filepath.Dir(l.subDir), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(other, ".git"), l.subDir); err != nil {
		t.Fatal(err)
	}
	write(t, "[core]\n\tbare = false\n\tworktree = ../../../../libs/sub\n", l.subDir, "config")
	write(t, "gitdir: ../../.git/modules/libs/sub\n", l.sub, ".git")
	return l
}

func headOf(dir string) (string, error) {
	r, err := Open(dir)
	if err != nil {
		return "", err
	}
	defer r.Close()
	c, err := headCommit(r)
	if err != nil {
		return "", err
	}
	return c.Hash.String(), nil
}

func TestLinks(t *testing.T) {
	l := newLinks(t)
	for dir, want := range map[string]string{l.main: l.mainHead, l.worktree: l.worktreeHead, l.sub: l.subHead} {
		if got, err := headOf(dir); err != nil || got != want {
			t.Errorf("%s: %s, %v; want %s", dir, got, err, want)
		}
	}
	// Reached through a symbolic link.
	alias := filepath.Join(t.TempDir(), "alias")
	symlink(t, l.worktree, alias)
	if got, err := headOf(alias); err != nil || got != l.worktreeHead {
		t.Errorf("through a symbolic link: %s, %v", got, err)
	}
}

// TestLinkVariants: other layouts that git writes.
func TestLinkVariants(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(t *testing.T, l links)
		sub   bool
	}{
		"relative worktree": {setup: func(t *testing.T, l links) {
			write(t, "gitdir: ../main/.git/worktrees/wt\n", l.worktree, ".git")
			write(t, "../../../../wt/.git\n", l.worktreeDir, "gitdir")
		}},
		"detached, CRLF": {setup: func(t *testing.T, l links) {
			write(t, l.worktreeHead+"\r\n", l.worktreeDir, "HEAD")
			write(t, "gitdir: "+l.worktreeDir+"\r\n", l.worktree, ".git")
		}},
		"absolute submodule": {sub: true, setup: func(t *testing.T, l links) {
			write(t, "gitdir: "+l.subDir, l.sub, ".git")
			write(t, "[core]\nworktree = \""+filepath.ToSlash(l.sub)+"\"\n", l.subDir, "config")
		}},
		"sparse submodule": {sub: true, setup: func(t *testing.T, l links) {
			write(t, "[core]\n\tbare = false\n[extensions]\n\tworktreeConfig = true\n", l.subDir, "config")
			write(t, "[core]\n\tworktree = ../../../../libs/sub\n", l.subDir, "config.worktree")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLinks(t)
			tc.setup(t, l)
			dir, want := l.worktree, l.worktreeHead
			if tc.sub {
				dir, want = l.sub, l.subHead
			}
			if got, err := headOf(dir); err != nil || got != want {
				t.Errorf("%s, %v; want %s", got, err, want)
			}
		})
	}
}

// TestLinksNotFollowed: a .git file alone opens nothing. The repository it
// names is intact in every case, so only the missing proof stops it.
func TestLinksNotFollowed(t *testing.T) {
	for name, tc := range map[string]struct {
		// setup returns the directory to open.
		setup func(t *testing.T, l links) string
		want  error
	}{
		"git directory of another project": {func(t *testing.T, l links) string {
			write(t, "gitdir: ../main/.git", l.base, "evil", ".git")
			return filepath.Join(l.base, "evil")
		}, ErrGitFile},
		"worktree of another directory": {func(t *testing.T, l links) string {
			write(t, "gitdir: "+l.worktreeDir, l.base, "evil", ".git")
			return filepath.Join(l.base, "evil")
		}, ErrGitFile},
		"submodule of another directory": {func(t *testing.T, l links) string {
			write(t, "gitdir: "+l.subDir, l.main, "evil", ".git")
			return filepath.Join(l.main, "evil")
		}, ErrGitFile},
		"moved worktree": {func(t *testing.T, l links) string {
			moved := filepath.Join(l.base, "moved")
			if err := os.Rename(l.worktree, moved); err != nil {
				t.Fatal(err)
			}
			return moved
		}, ErrGitFile},
		"commondir elsewhere": {func(t *testing.T, l links) string {
			// All of it is made up inside of the directory, except for the
			// repository it wants to be read.
			evil := filepath.Join(l.base, "evil")
			write(t, "gitdir: x/worktrees/y", evil, ".git")
			write(t, filepath.Join(l.main, ".git"), evil, "x", "worktrees", "y", "commondir")
			write(t, filepath.Join(evil, ".git"), evil, "x", "worktrees", "y", "gitdir")
			write(t, l.mainHead, evil, "x", "worktrees", "y", "HEAD")
			return evil
		}, ErrGitFile},
		"repository above the work tree": {func(t *testing.T, l links) string {
			evil := filepath.Join(l.main, ".git", "worktrees")
			write(t, "gitdir: y", evil, ".git")
			write(t, "../..", evil, "y", "commondir")
			write(t, filepath.Join(evil, ".git"), evil, "y", "gitdir")
			write(t, l.mainHead, evil, "y", "HEAD")
			return evil
		}, ErrGitFile},
		"proof beside the work tree": {func(t *testing.T, l links) string {
			// The scanned directory has the name "worktrees", so whoever made
			// it controls everything but the repository above it.
			evil := filepath.Join(l.main, ".git", "worktrees", "p", "sub")
			write(t, "gitdir: ../../y", evil, ".git")
			write(t, "../..", l.main, ".git", "worktrees", "y", "commondir")
			write(t, filepath.Join(evil, ".git"), l.main, ".git", "worktrees", "y", "gitdir")
			write(t, l.mainHead, l.main, ".git", "worktrees", "y", "HEAD")
			return evil
		}, ErrGitFile},
		"proof above the work tree": {func(t *testing.T, l links) string {
			// The same for a scanned directory inside one of that name.
			scanned := filepath.Join(l.main, ".git", "worktrees", "y")
			evil := filepath.Join(scanned, "sub")
			write(t, "gitdir: ..", evil, ".git")
			write(t, "../..", scanned, "commondir")
			write(t, filepath.Join(evil, ".git"), scanned, "gitdir")
			write(t, l.mainHead, scanned, "HEAD")
			return evil
		}, ErrGitFile},
		"work tree is the target": {func(t *testing.T, l links) string {
			evil := filepath.Join(l.main, ".git", "worktrees", "evil")
			write(t, "gitdir: .", evil, ".git")
			write(t, "../..", evil, "commondir")
			write(t, filepath.Join(evil, ".git"), evil, "gitdir")
			write(t, l.mainHead, evil, "HEAD")
			return evil
		}, ErrGitFile},
		"symbolic link to objects": {func(t *testing.T, l links) string {
			evil := filepath.Join(l.base, "evil")
			write(t, "gitdir: x", evil, ".git")
			write(t, "[core]\nworktree = ..", evil, "x", "config")
			write(t, l.mainHead, evil, "x", "HEAD")
			symlink(t, filepath.Join(l.main, ".git", "objects"), filepath.Join(evil, "x", "objects"))
			return evil
		}, ErrUnsupported},
		"symbolic link to a repository": {func(t *testing.T, l links) string {
			evil := filepath.Join(l.base, "evil")
			write(t, "gitdir: x/worktrees/y", evil, ".git")
			write(t, "../..", evil, "y", "commondir")
			write(t, filepath.Join(evil, ".git"), evil, "y", "gitdir")
			symlink(t, filepath.Join(l.main, ".git"), filepath.Join(evil, "x"))
			return evil
		}, ErrGitFile},
		"symbolic link as proof": {func(t *testing.T, l links) string {
			evil := filepath.Join(l.base, "evil")
			write(t, "gitdir: x", evil, ".git")
			write(t, "[core]\nworktree = ..", evil, "real")
			if err := os.Mkdir(filepath.Join(evil, "x"), 0o750); err != nil {
				t.Fatal(err)
			}
			symlink(t, "../real", filepath.Join(evil, "x", "config"))
			return evil
		}, ErrGitFile},
		"alternates in a followed submodule": {func(t *testing.T, l links) string {
			write(t, filepath.Join(l.main, ".git", "objects")+"\n", l.subDir, "objects", "info", "alternates")
			write(t, l.mainHead, l.subDir, "HEAD")
			return l.sub
		}, ErrMissing},
		"reference of one worktree": {func(t *testing.T, l links) string {
			write(t, "ref: refs/bisect/bad", l.worktreeDir, "HEAD")
			return l.worktree
		}, ErrUnsupported},
		"reftable": {func(t *testing.T, l links) string {
			write(t, "", l.main, ".git", "reftable", "tables.list")
			return l.worktree
		}, ErrUnsupported},
		"file as target": {func(t *testing.T, l links) string {
			write(t, "gitdir: ../main/.git/HEAD", l.base, "evil", ".git")
			return filepath.Join(l.base, "evil")
		}, ErrGitFile},
		"device": {func(t *testing.T, l links) string {
			write(t, "gitdir: /dev/zero", l.base, "evil", ".git")
			return filepath.Join(l.base, "evil")
		}, ErrGitFile},
		"nothing there": {func(t *testing.T, l links) string {
			write(t, "gitdir: ../none", l.base, "evil", ".git")
			return filepath.Join(l.base, "evil")
		}, ErrGitFile},
		"huge file": {func(t *testing.T, l links) string {
			write(t, "gitdir: "+strings.Repeat("x", maxLink), l.base, "evil", ".git")
			return filepath.Join(l.base, "evil")
		}, ErrGitFile},
		"huge configuration": {func(t *testing.T, l links) string {
			write(t, "[core]\nworktree = ../../../../libs/sub\n"+strings.Repeat("#", maxConfig), l.subDir, "config")
			return l.sub
		}, ErrGitFile},
		"not a link": {func(t *testing.T, l links) string {
			write(t, "../main/.git", l.base, "evil", ".git")
			return filepath.Join(l.base, "evil")
		}, ErrGitFile},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLinks(t)
			dir := tc.setup(t, l)
			got, err := headOf(dir)
			if !errors.Is(err, tc.want) {
				t.Errorf("%s, %v; want %v", got, err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), filepath.Base(l.base)+string(filepath.Separator)) {
				t.Errorf("the error names a path: %v", err)
			}
		})
	}
}

// TestLinksOfGit compares with what the real git writes.
func TestLinksOfGit(t *testing.T) {
	base := t.TempDir()
	lib, main := filepath.Join(base, "lib"), filepath.Join(base, "main")
	for _, dir := range []string{lib, main} {
		write(t, dir, dir, "f.txt")
		git(t, dir, "init", "-q")
		git(t, dir, "add", "-A")
		git(t, dir, "commit", "-q", "-m", "one")
	}
	allow := []string{"-c", "protocol.file.allow=always"}
	git(t, main, append(allow, "submodule", "add", "-q", "../lib", "libs/first")...)
	git(t, main, "commit", "-q", "-am", "two")
	git(t, main, "repack", "-adq")
	git(t, main, "pack-refs", "--all")
	git(t, main, "worktree", "add", "-q", "-b", "topic", filepath.Join(base, "topic"))
	git(t, main, "worktree", "add", "-q", "--detach", filepath.Join(base, "detached"), "HEAD~1")
	// Older versions of git ignore the setting and write absolute paths.
	git(t, main, "-c", "worktree.useRelativePaths=true", "worktree", "add", "-q", "--detach", "../relative")
	topic, sub := filepath.Join(base, "topic"), filepath.Join(main, "libs", "first")
	git(t, topic, "commit", "-q", "--allow-empty", "-m", "three")
	git(t, topic, append(allow, "submodule", "update", "-q", "--init")...)
	git(t, sub, "worktree", "add", "-q", "--detach", filepath.Join(base, "of-submodule"))
	for _, dir := range []string{
		main, sub, topic, filepath.Join(base, "detached"), filepath.Join(base, "relative"),
		filepath.Join(topic, "libs", "first"), filepath.Join(base, "of-submodule"),
	} {
		if fi, err := os.Lstat(filepath.Join(dir, ".git")); err != nil || fi.IsDir() != (dir == main) {
			t.Fatalf("%s: .git is not what the test expects: %v", dir, err)
		}
		want, err := temprepo.GitOutput(dir, "rev-parse", "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := headOf(dir); err != nil || got != strings.TrimSpace(want) {
			t.Errorf("%s: %s, %v; want %s", dir, got, err, want)
		}
	}
	// Sparse checkouts move core.worktree of a submodule to another file.
	git(t, sub, "sparse-checkout", "set", "--no-cone", "/*")
	if _, err := headOf(sub); err != nil {
		t.Errorf("sparse submodule: %v", err)
	}
}

func TestCheckPointer(t *testing.T) {
	const share = `\\server\share`
	for _, tc := range []struct {
		in, volume string
		windows    bool
		want       string // empty when refused
		absolute   bool
	}{
		{"../x/.git", "", false, "../x/.git", false},
		{"/x/.git", "", false, "/x/.git", true},
		{`C:\x`, "", false, `C:\x`, false}, // an ordinary name on Unix
		{"", "", false, "", false},
		{"/x\x00", "", false, "", false},
		{"/x\n/y", "", false, "", false},

		{"C:/Users/x/.git/worktrees/w", "C:", true, "C:/Users/x/.git/worktrees/w", true},
		{`d:\x`, "C:", true, "d:/x", true},
		{`..\x`, "C:", true, "../x", false},
		{"../x", share, true, "../x", false},
		{"//server/share/x", share, true, "//server/share/x", true},
		{`\\SERVER\Share\x`, share, true, "//SERVER/Share/x", true},
		{"//server/share/x", "C:", true, "", false},
		{"//other/share/x", share, true, "", false},
		{"//server/shared/x", share, true, "", false},
		{"//server/share", share, true, "", false},
		{`\\?\C:\x`, "C:", true, "", false},
		{`\\?\C:\x`, `\\?\C:`, true, "", false},
		{`\\.\pipe\x`, "C:", true, "", false},
		{"/x", "C:", true, "", false},
		{`\x`, "C:", true, "", false},
		{"C:x", "C:", true, "", false},
		{"C:", "C:", true, "", false},
		{"1:/x", "C:", true, "", false},
		{"C:/x:stream", "C:", true, "", false},
		{"x:stream", "C:", true, "", false},
	} {
		got, abs, err := checkPointer(tc.in, tc.volume, tc.windows)
		if got != tc.want || abs != tc.absolute || (err != nil) != (tc.want == "") {
			t.Errorf("checkPointer(%q, %q, %v) = %q, %v, %v", tc.in, tc.volume, tc.windows, got, abs, err)
		}
	}
}

func TestParseConfig(t *testing.T) {
	for in, want := range map[string]config{
		"":                                    {},
		"[core]\n\tworktree = ../a b  # note": {worktree: "../a b"},
		"[CORE] WorkTree=\"C:/a;b \" ; x\r\n": {worktree: "C:/a;b "},
		"\ufeff[core]\nworktree = a\\\n  b\n": {worktree: "a  b"},
		"[core]\nworktree = \"a\\\\b\\\"\"":   {worktree: `a\b"`},
		"[core]\nworktree = a\nworktree = b":  {worktree: "b"},
		"[core \"x\"]\nworktree = a\n[remote \"]\"]\nurl = x\n[core]\nbare": {},
		"# [core]\n[include]\npath = x\n[extensions]\nworktreeConfig":       {perWorktree: true},
		"[extensions]\nworktreeConfig = true\nworktreeConfig = false":       {},
	} {
		if got, err := parseConfig([]byte(in)); err != nil || got != want {
			t.Errorf("%q: %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"worktree = x", "[core", "[core\n]", "[core]\nworktree", "[core]\nworktree = \"x", "[core]\nworktree = \\x",
		"[core]\nworktree = x\\", "[core]\n= x", "[core]\nwork tree = x",
	} {
		if got, err := parseConfig([]byte(in)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%q: %+v, %v", in, got, err)
		}
	}
}

// FuzzLink: whatever .git, the files of its target and the configuration
// say, a directory without a back pointer from outside only gets a
// repository of its own.
func FuzzLink(f *testing.F) {
	f.Add("gitdir: ../main/.git/worktrees/wt\n", "../..\n", "../../../.git", "[core]\nworktree = ..")
	f.Add("gitdir: ../main/.git\n", "", "", "")
	f.Add("gitdir: x/worktrees/y", "../..", "../../../.git", "")
	f.Add("gitdir: x", "", "", "[core]\n\tworktree = \"..\" # x\n")
	base := f.TempDir()
	secret := gitfixture.Init(f, filepath.Join(base, "main")).Commit(day, map[string]string{"a": "secret"})
	f.Fuzz(func(t *testing.T, link, common, back, cfg string) {
		dir, err := os.MkdirTemp(base, "evil")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		for name, content := range map[string]string{
			".git": link, "x/config": cfg, "x/HEAD": secret, "x/worktrees/y/commondir": common, "x/worktrees/y/gitdir": back, "x/worktrees/y/HEAD": secret,
		} {
			write(t, content, dir, filepath.FromSlash(name))
		}
		if got, err := headOf(dir); err == nil {
			t.Fatalf("read commit %s", got)
		}
	})
}

// FuzzPointer: an accepted Windows path is on a drive, or on the share of
// the work tree.
func FuzzPointer(f *testing.F) {
	for _, s := range []string{"C:/x", `\\server\share\x`, "//?/C:/x", "../x", "x:y", "/x"} {
		f.Add(s, `\\server\share`)
		f.Add(s, "C:")
	}
	f.Fuzz(func(t *testing.T, p, volume string) {
		got, absolute, err := checkPointer(p, volume, true)
		if err != nil {
			return
		}
		if strings.Contains(got, `\`) || strings.ContainsAny(got, "\x00\n") {
			t.Fatalf("%q", got)
		}
		network := strings.HasPrefix(got, "//")
		if network && !strings.HasPrefix(strings.ReplaceAll(volume, `\`, "/"), "//") {
			t.Fatalf("network path %q from volume %q", got, volume)
		}
		if absolute != (network || len(got) > 2 && got[1] == ':') || !absolute && strings.HasPrefix(got, "/") {
			t.Fatalf("%q: absolute = %v", got, absolute)
		}
		if runtime.GOOS == "windows" && !network && absolute != filepath.IsAbs(filepath.FromSlash(got)) {
			t.Fatalf("%q: filepath disagrees", got)
		}
	})
}

func FuzzParseConfig(f *testing.F) {
	f.Add([]byte("[core]\n\tworktree = ../a # x\n[extensions]\nworktreeConfig = true\n"))
	f.Add([]byte("[remote \"a\\\"]\"]\nurl = \"x\\\n\" ; y"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if cfg, err := parseConfig(data); err != nil && cfg != (config{}) {
			t.Fatalf("%+v with %v", cfg, err)
		}
	})
}
