// SPDX-License-Identifier: AGPL-3.0-or-later

package temprepo

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil"
)

func TestNewWritesTree(t *testing.T) {
	root := New(t, map[string]string{
		"go.mod":           "module example.test/app\n",
		"a/b/c.txt":        "deep",
		"empty/":           "",
		"web/package.json": `{"name":"app"}`,
	}, Options{})

	for rel, want := range map[string]string{
		"go.mod":           "module example.test/app\n",
		"a/b/c.txt":        "deep",
		"web/package.json": `{"name":"app"}`,
	} {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", rel, got, want)
		}
	}
	if info, err := os.Stat(filepath.Join(root, "empty")); err != nil || !info.IsDir() {
		t.Errorf("empty/ was not created as a directory: %v", err)
	}
	if !filepath.IsAbs(root) {
		t.Errorf("root %q is not absolute", root)
	}
}

func TestCleanPathRejectsUnsafe(t *testing.T) {
	for _, name := range []string{
		"", "/", "/etc/passwd", "../x", "a/../../x", "a/../b", "./a", "a//b",
		`a\b`, `C:\x`, "C:/x", "c:x", "a\x00b",
	} {
		if p, err := CleanPath(name); err == nil {
			t.Errorf("CleanPath(%q) = %q, want error", name, p)
		}
	}
	for name, want := range map[string]string{
		"a":      "a",
		"a/b.go": filepath.Join("a", "b.go"),
		"dir/":   "dir",
		".hid":   ".hid",
		"a..b":   "a..b",
	} {
		got, err := CleanPath(name)
		if err != nil || got != want {
			t.Errorf("CleanPath(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
}

func TestWriteRejectsEscapeAndDirContent(t *testing.T) {
	root := t.TempDir()
	if err := Write(root, map[string]string{"../escape.txt": "x"}); err == nil {
		t.Error("Write accepted a path escaping the root")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "escape.txt")); err == nil {
		t.Error("file was written outside the root")
	}
	if err := Write(root, map[string]string{"d/": "content"}); err == nil {
		t.Error("Write accepted content for a directory entry")
	}
}

// recorder adds the TempDir and Skipf methods to testutil.Recorder.
type recorder struct {
	testutil.Recorder
	dir     string
	skipped bool
}

func (r *recorder) TempDir() string { return r.dir }
func (r *recorder) Skipf(format string, args ...any) {
	r.skipped = true
	r.Logf(format, args...)
}

func TestNewReportsInvalidPath(t *testing.T) {
	rec := &recorder{dir: t.TempDir()}
	New(rec, map[string]string{"/abs": "x"}, Options{})
	if !rec.Fatal {
		t.Fatalf("expected fatal failure, got %+v", rec.Recorder)
	}
}

const sampleTxtar = `comment line, ignored
-- go.mod --
module example.test/app
-- sub/dir/file.txt --
line 1
line 2
-- empty.txt --
-- last.txt --
no trailing newline`

func TestParseTxtar(t *testing.T) {
	files, err := ParseTxtar([]byte(sampleTxtar))
	if err != nil {
		t.Fatal(err)
	}
	want := []File{
		{Name: "go.mod", Data: []byte("module example.test/app\n")},
		{Name: "sub/dir/file.txt", Data: []byte("line 1\nline 2\n")},
		{Name: "empty.txt", Data: []byte{}},
		{Name: "last.txt", Data: []byte("no trailing newline\n")},
	}
	if len(files) != len(want) {
		t.Fatalf("got %d files, want %d: %+v", len(files), len(want), files)
	}
	for i := range want {
		if files[i].Name != want[i].Name || !bytes.Equal(files[i].Data, want[i].Data) {
			t.Errorf("file %d = {%q %q}, want {%q %q}", i, files[i].Name, files[i].Data, want[i].Name, want[i].Data)
		}
	}
}

func TestParseTxtarCRLFAndErrors(t *testing.T) {
	files, err := ParseTxtar([]byte("-- a.txt --\r\nx\r\n"))
	if err != nil || len(files) != 1 || string(files[0].Data) != "x\n" {
		t.Errorf("CRLF archive parsed as %+v, %v", files, err)
	}
	for _, bad := range []string{
		"-- ../x --\n",
		"-- /abs --\n",
		"-- a --\n-- a --\n",
	} {
		if _, err := ParseTxtar([]byte(bad)); err == nil {
			t.Errorf("ParseTxtar(%q) succeeded, want error", bad)
		}
	}
}

func TestFormatTxtarRoundTrip(t *testing.T) {
	files, err := ParseTxtar([]byte(sampleTxtar))
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseTxtar(FormatTxtar(files))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(FormatTxtar(files), FormatTxtar(again)) {
		t.Errorf("round trip changed the archive")
	}
}

func TestFromTxtar(t *testing.T) {
	root := FromTxtar(t, []byte(sampleTxtar), Options{})
	got, err := os.ReadFile(filepath.Join(root, "sub", "dir", "file.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "line 1\nline 2\n" {
		t.Errorf("file.txt = %q", got)
	}
}

func TestGitRepo(t *testing.T) {
	if !GitAvailable() {
		t.Skip("git is not installed")
	}
	root := New(t, map[string]string{
		"README.md":     "hello\n",
		"src/main.go":   "package main\n",
		"src/nested/x/": "",
	}, Options{Git: true})

	branch, err := GitOutput(root, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(branch) != "main" {
		t.Errorf("branch = %q, want main", branch)
	}
	status, err := GitOutput(root, "status", "--porcelain")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(status) != "" {
		t.Errorf("worktree not clean after initial commit:\n%s", status)
	}
	tracked, err := GitOutput(root, "ls-files")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(tracked); strings.Join(got, ",") != "README.md,src/main.go" {
		t.Errorf("tracked files = %v", got)
	}

	// The same tree must produce the same commit on every run and machine.
	again := New(t, map[string]string{
		"README.md":     "hello\n",
		"src/main.go":   "package main\n",
		"src/nested/x/": "",
	}, Options{Git: true})
	h1, err1 := GitOutput(root, "rev-parse", "HEAD")
	h2, err2 := GitOutput(again, "rev-parse", "HEAD")
	if err1 != nil || err2 != nil || h1 != h2 {
		t.Errorf("commit hashes differ: %q (%v) vs %q (%v)", h1, err1, h2, err2)
	}
}

func TestGitIgnoresEnclosingRepoEnv(t *testing.T) {
	if !GitAvailable() {
		t.Skip("git is not installed")
	}
	// Simulate running inside a git hook of another repository.
	t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), "not-a-repo"))
	root := New(t, map[string]string{"a.txt": "a\n"}, Options{Git: true})
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		t.Fatalf("repository was not created in the temp dir: %v", err)
	}
}

func TestGitErrorIncludesStderr(t *testing.T) {
	if !GitAvailable() {
		t.Skip("git is not installed")
	}
	err := Git(t.TempDir(), "rev-parse", "--verify", "no-such-ref")
	if err == nil || !strings.Contains(err.Error(), "git rev-parse") {
		t.Fatalf("err = %v, want a git rev-parse error", err)
	}
}

func FuzzParseTxtar(f *testing.F) {
	f.Add([]byte(sampleTxtar))
	f.Add([]byte("-- a --\n-- a --\n"))
	f.Add([]byte("-- ../x --\r\nx"))
	f.Add([]byte("---- --\n-- -- --\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		files, err := ParseTxtar(data)
		if err != nil {
			return
		}
		for _, file := range files {
			p, err := CleanPath(file.Name)
			if err != nil {
				t.Fatalf("ParseTxtar returned unsafe name %q: %v", file.Name, err)
			}
			if !filepath.IsLocal(p) {
				t.Fatalf("name %q is not local", file.Name)
			}
			if len(file.Data) > 0 && file.Data[len(file.Data)-1] != '\n' {
				t.Fatalf("file %q data does not end in newline", file.Name)
			}
		}
		again, err := ParseTxtar(FormatTxtar(files))
		if err != nil {
			t.Fatalf("formatted archive does not parse: %v", err)
		}
		if len(again) != len(files) {
			t.Fatalf("round trip: %d files, want %d", len(again), len(files))
		}
	})
}
