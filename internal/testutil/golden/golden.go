// SPDX-License-Identifier: AGPL-3.0-or-later

// Package golden compares test output against golden files stored under a
// package's testdata directory.
//
// Golden files are rewritten instead of compared when the test binary runs
// with -update, for example:
//
//	go test ./internal/report -run TestJSON -update
//
// Because -update is only defined in packages that import golden, running
// "go test ./... -update" would fail in other packages. Set the environment
// variable ANTGUARD_UPDATE_GOLDEN=1 instead to update across the whole module.
//
// Before comparing or writing, output is normalised: CRLF and lone CR line
// endings become LF, and absolute paths registered with ReplacePath are
// replaced by a stable placeholder using forward slashes, so golden files are
// identical on Linux, macOS and Windows.
package golden

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/testutil"
)

// UpdateEnv is the environment variable that forces golden files to be
// rewritten when set to "1" or "true".
const UpdateEnv = "ANTGUARD_UPDATE_GOLDEN"

var update = flag.Bool("update", false, "rewrite golden files instead of comparing them")

// Updating reports whether golden files are being rewritten in this run.
func Updating() bool {
	if update != nil && *update {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv(UpdateEnv)))
	return v == "1" || v == "true"
}

// Option configures normalisation.
type Option func(*config)

type replacement struct {
	old, placeholder string
}

type config struct {
	replacements []replacement
	dir          string
}

// ReplacePath replaces every occurrence of the absolute path abs with
// placeholder. The plain, forward-slash, JSON-escaped and symlink-resolved
// spellings of abs are all recognised, and path separators directly
// following a replaced occurrence are rewritten to "/". Use it for temporary
// directories, e.g. ReplacePath(root, "$ROOT").
func ReplacePath(abs, placeholder string) Option {
	return func(c *config) {
		if abs == "" {
			return
		}
		for _, v := range pathSpellings(abs) {
			c.replacements = append(c.replacements, replacement{old: v, placeholder: placeholder})
		}
	}
}

// Dir sets the directory holding golden files. The default is "testdata",
// relative to the package under test.
func Dir(dir string) Option {
	return func(c *config) { c.dir = dir }
}

func pathSpellings(abs string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	bases := []string{filepath.Clean(abs)}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		bases = append(bases, resolved)
	}
	for _, b := range bases {
		add(b)
		add(filepath.ToSlash(b))
		add(strings.ReplaceAll(b, `\`, `\\`))
		add(strings.ReplaceAll(b, `\`, "/"))
	}
	// Longest first, so a path is never partially replaced by a shorter
	// spelling that happens to be its prefix.
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// Normalize applies the normalisation used by Assert to data.
func Normalize(data []byte, opts ...Option) []byte {
	c := newConfig(opts)
	return []byte(normalize(string(data), c))
}

func newConfig(opts []Option) *config {
	c := &config{dir: "testdata"}
	for _, o := range opts {
		o(c)
	}
	return c
}

func normalize(s string, c *config) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	for _, r := range c.replacements {
		s = replacePath(s, r.old, r.placeholder)
	}
	return s
}

// replacePath replaces old by placeholder and turns the backslash separators
// of the path remainder that follows each occurrence into forward slashes.
func replacePath(s, old, placeholder string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, old)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		// "/tmp/abc" must not match inside "/tmp/abcdef".
		if end := i + len(old); end < len(s) && isNameByte(s[end]) {
			b.WriteString(s[:end])
			s = s[end:]
			continue
		}
		b.WriteString(s[:i])
		b.WriteString(placeholder)
		s = s[i+len(old):]
		// Rewrite the path tail: separators and path characters up to the
		// first character that cannot be part of a path in output text.
		j := 0
		for j < len(s) && !strings.ContainsRune(" \t\n\"'`,;:()[]{}<>|", rune(s[j])) {
			j++
		}
		tail := s[:j]
		tail = strings.ReplaceAll(tail, `\\`, "/")
		tail = strings.ReplaceAll(tail, `\`, "/")
		b.WriteString(tail)
		s = s[j:]
	}
}

func isNameByte(c byte) bool {
	return c == '_' || c == '-' || c == '~' ||
		(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// Path returns the path of the golden file called name.
func Path(name string, opts ...Option) string {
	c := newConfig(opts)
	return filepath.Join(c.dir, filepath.FromSlash(name))
}

// Assert compares got with the golden file testdata/<name> after
// normalisation. With -update (or ANTGUARD_UPDATE_GOLDEN=1) it writes the
// normalised output to the golden file instead. A mismatch fails the test
// with a line diff; a missing golden file fails with a hint to run -update.
func Assert(t testutil.TB, name string, got []byte, opts ...Option) {
	t.Helper()
	c := newConfig(opts)
	path := filepath.Join(c.dir, filepath.FromSlash(name))
	norm := normalize(string(got), c)

	if Updating() {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("golden: %v", err)
			return
		}
		if err := os.WriteFile(path, []byte(norm), 0o600); err != nil {
			t.Fatalf("golden: %v", err)
			return
		}
		t.Logf("golden: updated %s", filepath.ToSlash(path))
		return
	}

	wantRaw, err := os.ReadFile(path) // #nosec G304 -- path is built from the test's golden name
	if err != nil {
		if os.IsNotExist(err) {
			t.Fatalf("golden: %s does not exist; run the test with -update (or %s=1) to create it", filepath.ToSlash(path), UpdateEnv)
			return
		}
		t.Fatalf("golden: %v", err)
		return
	}
	// The golden file itself may have been checked out with CRLF endings.
	want := normalize(string(wantRaw), &config{})
	if want == norm {
		return
	}
	t.Errorf("golden: output does not match %s (-want +got):\n%s\nrun the test with -update (or %s=1) to accept the new output",
		filepath.ToSlash(path), Diff(want, norm), UpdateEnv)
}

// AssertString is Assert for string output.
func AssertString(t testutil.TB, name, got string, opts ...Option) {
	t.Helper()
	Assert(t, name, []byte(got), opts...)
}

// Diff returns a readable line-oriented diff of want and got, empty when they
// are equal.
func Diff(want, got string) string {
	if want == got {
		return ""
	}
	d := cmp.Diff(strings.Split(want, "\n"), strings.Split(got, "\n"))
	if d == "" {
		// Should not happen, but never report a mismatch without detail.
		return fmt.Sprintf("want %q\ngot  %q", want, got)
	}
	return d
}
