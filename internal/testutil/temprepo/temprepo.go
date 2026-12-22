// SPDX-License-Identifier: AGPL-3.0-or-later

// Package temprepo creates throwaway directory trees, optionally as git
// repositories, for tests that scan a project on disk.
//
// Trees are described either as a map from slash-separated relative paths to
// file contents or as a txtar archive:
//
//	-- go.mod --
//	module example.test/app
//	-- sub/package.json --
//	{"name": "app"}
//
// A path ending in "/" creates an empty directory. Paths are always written
// with forward slashes and converted with filepath, so the same description
// works on Windows. Absolute paths and paths escaping the root are rejected.
package temprepo

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/testutil"
)

// TB is the subset of testing.TB used by this package.
type TB interface {
	testutil.TB
	TempDir() string
	Skipf(format string, args ...any)
}

// Options controls how a tree is created.
type Options struct {
	// Git initialises a git repository with branch "main" and commits every
	// file. The test is skipped when git is not installed.
	Git bool
}

// File is one entry of a txtar archive.
type File struct {
	Name string
	Data []byte
}

// Write materialises files under root, creating parent directories. Keys are
// slash-separated relative paths; a key ending in "/" creates an empty
// directory. Entries are written in sorted order.
func Write(root string, files map[string]string) error {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := writeEntry(root, name, []byte(files[name])); err != nil {
			return err
		}
	}
	return nil
}

// CleanPath validates a slash-separated relative path and returns it in the
// host's filepath form. Trailing slashes are removed.
func CleanPath(name string) (string, error) {
	trimmed := strings.TrimSuffix(name, "/")
	switch {
	case trimmed == "":
		return "", fmt.Errorf("temprepo: empty path %q", name)
	case strings.Contains(trimmed, `\`):
		return "", fmt.Errorf("temprepo: path %q must use forward slashes", name)
	case strings.ContainsRune(trimmed, 0):
		return "", fmt.Errorf("temprepo: path %q contains NUL", name)
	case path.IsAbs(trimmed) || (len(trimmed) >= 2 && trimmed[1] == ':'):
		return "", fmt.Errorf("temprepo: path %q must be relative", name)
	case path.Clean(trimmed) != trimmed:
		return "", fmt.Errorf("temprepo: path %q is not clean", name)
	}
	p := filepath.FromSlash(trimmed)
	if !filepath.IsLocal(p) {
		return "", fmt.Errorf("temprepo: path %q escapes the root", name)
	}
	return p, nil
}

func writeEntry(root, name string, data []byte) error {
	rel, err := CleanPath(name)
	if err != nil {
		return err
	}
	full := filepath.Join(root, rel)
	if strings.HasSuffix(name, "/") {
		if len(data) != 0 {
			return fmt.Errorf("temprepo: directory entry %q has content", name)
		}
		return os.MkdirAll(full, 0o750)
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		return err
	}
	return os.WriteFile(full, data, 0o600)
}

// New creates a tree from files in a fresh temporary directory and returns
// its absolute path. The directory is removed when the test ends.
func New(t TB, files map[string]string, opts Options) string {
	t.Helper()
	root := t.TempDir()
	if err := Write(root, files); err != nil {
		t.Fatalf("%v", err)
		return root
	}
	if opts.Git {
		initGit(t, root)
	}
	return root
}

// FromTxtar creates a tree from a txtar archive in a fresh temporary
// directory. The archive comment (text before the first file) is ignored.
func FromTxtar(t TB, archive []byte, opts Options) string {
	t.Helper()
	files, err := ParseTxtar(archive)
	if err != nil {
		t.Fatalf("%v", err)
		return ""
	}
	root := t.TempDir()
	for _, f := range files {
		if err := writeEntry(root, f.Name, f.Data); err != nil {
			t.Fatalf("%v", err)
			return root
		}
	}
	if opts.Git {
		initGit(t, root)
	}
	return root
}

// ParseTxtar parses a txtar archive: optional comment text followed by files,
// each introduced by a marker line "-- name --". Every file's content ends
// with a newline unless it is empty. Carriage returns at line ends are
// dropped, so CRLF archives parse like LF ones, and duplicate names are rejected. Names are validated with
// CleanPath.
func ParseTxtar(data []byte) ([]File, error) {
	var (
		files []File
		cur   = -1 // index of the file being read
		seen  = map[string]bool{}
	)
	for len(data) > 0 {
		line := data
		next := []byte(nil)
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, next = data[:i], data[i+1:]
		}
		// Accept CRLF (and stray CRs before a line end) from Windows checkouts.
		line = bytes.TrimRight(line, "\r")
		if name, ok := marker(line); ok {
			if _, err := CleanPath(name); err != nil {
				return nil, err
			}
			if seen[name] {
				return nil, fmt.Errorf("temprepo: duplicate txtar file %q", name)
			}
			seen[name] = true
			files = append(files, File{Name: name})
			cur = len(files) - 1
		} else if cur >= 0 {
			files[cur].Data = append(files[cur].Data, line...)
			files[cur].Data = append(files[cur].Data, '\n')
		}
		data = next
	}
	for i := range files {
		if files[i].Data == nil {
			files[i].Data = []byte{}
		}
	}
	return files, nil
}

func marker(line []byte) (string, bool) {
	s := string(line)
	if !strings.HasPrefix(s, "-- ") || !strings.HasSuffix(s, " --") || len(s) < len("-- x --") {
		return "", false
	}
	name := strings.TrimSpace(s[3 : len(s)-3])
	return name, name != ""
}

// FormatTxtar renders files as a txtar archive, the inverse of ParseTxtar.
func FormatTxtar(files []File) []byte {
	var b bytes.Buffer
	for _, f := range files {
		fmt.Fprintf(&b, "-- %s --\n", f.Name)
		b.Write(f.Data)
		if len(f.Data) > 0 && f.Data[len(f.Data)-1] != '\n' {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// GitAvailable reports whether a git executable is on PATH.
func GitAvailable() bool {
	_, err := exec.LookPath("git")
	return err == nil
}

// fixedDate keeps commit hashes of generated repositories reproducible.
const fixedDate = "2000-01-01T00:00:00Z"

func initGit(t TB, root string) {
	t.Helper()
	if !GitAvailable() {
		t.Skipf("temprepo: git is not installed")
		return
	}
	steps := [][]string{
		{"init", "-q"},
		{"add", "-A"},
		{"commit", "-q", "--allow-empty", "-m", "initial"},
	}
	for _, args := range steps {
		if err := Git(root, args...); err != nil {
			t.Fatalf("%v", err)
			return
		}
	}
}

// Git runs git in dir with a hermetic environment: user and system config
// files are ignored, identity, dates and branch defaults are fixed, and
// commit signing and hooks are off. It returns combined output in the error
// on failure.
func Git(dir string, args ...string) error {
	_, err := GitOutput(dir, args...)
	return err
}

// GitOutput is Git returning standard output.
func GitOutput(dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	full := append([]string{
		"-c", "commit.gpgsign=false",
		"-c", "tag.gpgsign=false",
		"-c", "core.autocrlf=false",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "init.defaultBranch=main",
		"-c", "user.name=antguard test",
		"-c", "user.email=test@antguard.invalid",
	}, args...)
	cmd := exec.CommandContext(ctx, "git", full...) // #nosec G204 -- fixed binary, arguments from tests
	cmd.Dir = dir
	cmd.Env = append(gitFreeEnv(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_AUTHOR_DATE="+fixedDate,
		"GIT_COMMITTER_DATE="+fixedDate,
		"GIT_TERMINAL_PROMPT=0",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("temprepo: git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// gitFreeEnv returns the process environment without GIT_* variables. Tests
// may run inside a git hook, where GIT_DIR or GIT_INDEX_FILE would otherwise
// point the child git at the enclosing repository.
func gitFreeEnv() []string {
	env := os.Environ()
	out := env[:0:0]
	for _, kv := range env {
		if !strings.HasPrefix(strings.ToUpper(kv), "GIT_") {
			out = append(out, kv)
		}
	}
	return out
}
