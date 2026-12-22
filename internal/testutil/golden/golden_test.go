// SPDX-License-Identifier: AGPL-3.0-or-later

package golden

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil"
)

// TestExample is the reference usage: it compares rendered output, which
// contains a temporary directory and CRLF line endings, with a committed
// golden file.
func TestExample(t *testing.T) {
	root := t.TempDir()
	lock := filepath.Join(root, "app", "package-lock.json")
	got := "scanned " + lock + "\r\n" +
		`{"path":"` + strings.ReplaceAll(lock, `\`, `\\`) + `"}` + "\r\n"
	AssertString(t, "example.golden", got, ReplacePath(root, "$ROOT"))
}

func TestNormalize(t *testing.T) {
	tests := []struct {
		name string
		in   string
		root string
		want string
	}{
		{name: "crlf", in: "a\r\nb\r\n", want: "a\nb\n"},
		{name: "lone cr", in: "a\rb", want: "a\nb"},
		{name: "unix path", in: "at /tmp/r1/x/y.json: bad", root: "/tmp/r1", want: "at $ROOT/x/y.json: bad"},
		{name: "prefix only is not a match", in: "/tmp/r1abc and /tmp/r1", root: "/tmp/r1", want: "/tmp/r1abc and $ROOT"},
		{name: "repeated", in: "/tmp/r1 /tmp/r1/a", root: "/tmp/r1", want: "$ROOT $ROOT/a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var opts []Option
			if tt.root != "" {
				opts = append(opts, ReplacePath(tt.root, "$ROOT"))
			}
			if got := string(Normalize([]byte(tt.in), opts...)); got != tt.want {
				t.Errorf("Normalize(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestReplacePathWindowsSpellings exercises the Windows spellings directly,
// independent of the host OS.
func TestReplacePathWindowsSpellings(t *testing.T) {
	c := &config{}
	for _, old := range []string{`C:\\Users\\ci\\tmp`, `C:\Users\ci\tmp`, `C:/Users/ci/tmp`} {
		c.replacements = append(c.replacements, replacement{old: old, placeholder: "$ROOT"})
	}
	in := `open C:\Users\ci\tmp\go.mod; {"p":"C:\\Users\\ci\\tmp\\a\\b.txt"} C:/Users/ci/tmp/c`
	want := `open $ROOT/go.mod; {"p":"$ROOT/a/b.txt"} $ROOT/c`
	if got := normalize(in, c); got != want {
		t.Errorf("normalize = %q, want %q", got, want)
	}
}

func TestAssertMismatchShowsDiff(t *testing.T) {
	skipIfUpdating(t)
	t.Setenv(UpdateEnv, "")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.golden"), []byte("line one\nline two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &testutil.Recorder{}
	AssertString(rec, "x.golden", "line one\nline 2\n", Dir(dir))
	if !rec.Failed || rec.Fatal {
		t.Fatalf("expected a non-fatal failure, got %+v", rec)
	}
	msg := strings.Join(rec.Messages, "\n")
	for _, want := range []string{"-want +got", `"line two"`, `"line 2"`, "-update"} {
		if !strings.Contains(msg, want) {
			t.Errorf("failure message lacks %q:\n%s", want, msg)
		}
	}
}

func TestAssertGoldenWithCRLFMatches(t *testing.T) {
	skipIfUpdating(t)
	t.Setenv(UpdateEnv, "")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.golden"), []byte("a\r\nb\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &testutil.Recorder{}
	AssertString(rec, "x.golden", "a\nb\n", Dir(dir))
	if rec.Failed {
		t.Fatalf("unexpected failure: %v", rec.Messages)
	}
}

func TestAssertMissingGolden(t *testing.T) {
	skipIfUpdating(t)
	t.Setenv(UpdateEnv, "")
	rec := &testutil.Recorder{}
	AssertString(rec, "missing.golden", "x", Dir(t.TempDir()))
	if !rec.Fatal || !strings.Contains(strings.Join(rec.Messages, ""), "does not exist") {
		t.Fatalf("expected fatal missing-file failure, got %+v", rec)
	}
}

func TestAssertUpdateWritesNormalised(t *testing.T) {
	skipIfUpdating(t)
	t.Setenv(UpdateEnv, "1")
	dir := t.TempDir()
	rec := &testutil.Recorder{}
	AssertString(rec, "sub/new.golden", "x\r\ny\r\n", Dir(dir))
	if rec.Failed {
		t.Fatalf("unexpected failure: %v", rec.Messages)
	}
	got, err := os.ReadFile(filepath.Join(dir, "sub", "new.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "x\ny\n" {
		t.Errorf("written golden = %q, want %q", got, "x\ny\n")
	}
}

func TestUpdatingEnv(t *testing.T) {
	skipIfUpdating(t)
	for _, tt := range []struct {
		val  string
		want bool
	}{{"", false}, {"0", false}, {"1", true}, {"true", true}, {" TRUE ", true}} {
		t.Setenv(UpdateEnv, tt.val)
		if got := Updating(); got != tt.want {
			t.Errorf("Updating() with %s=%q = %v, want %v", UpdateEnv, tt.val, got, tt.want)
		}
	}
}

func TestDiffEqual(t *testing.T) {
	if d := Diff("a", "a"); d != "" {
		t.Errorf("Diff of equal strings = %q, want empty", d)
	}
}

func TestPath(t *testing.T) {
	if got, want := Path("a/b.golden"), filepath.Join("testdata", "a", "b.golden"); got != want {
		t.Errorf("Path = %q, want %q", got, want)
	}
}

// skipIfUpdating skips tests of the helper itself when the package runs with
// -update, since the flag deliberately overrides the comparison behaviour.
func skipIfUpdating(t *testing.T) {
	t.Helper()
	if *update {
		t.Skip("helper self-test is not meaningful with -update")
	}
}
