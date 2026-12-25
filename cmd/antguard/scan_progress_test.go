// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// fakeTerminal makes every writer a terminal that shows progress at once.
func fakeTerminal(t *testing.T) {
	t.Helper()
	width, delay, every := terminalWidth, progressDelay, progressEvery
	terminalWidth = func(io.Writer) (int, bool) { return 100, true }
	progressDelay, progressEvery = 0, 50*time.Microsecond
	t.Cleanup(func() { terminalWidth, progressDelay, progressEvery = width, delay, every })
}

// visible returns the lines that stay on a terminal after out.
func visible(out string) string {
	var lines []string
	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		var screen []rune
		for part := range strings.SplitSeq(line, "\r") {
			p := []rune(part)
			screen = append(p, screen[min(len(p), len(screen)):]...)
		}
		lines = append(lines, strings.TrimRight(string(screen), " "))
	}
	return strings.Join(lines, "\n")
}

func progressRepo(t *testing.T) string {
	t.Helper()
	files := npmLock("7.5.1")
	files["Gemfile.lock"] = "GEM\n"
	return temprepo.New(t, files, temprepo.Options{})
}

// progressCommands are the commands that scan a project.
var progressCommands = map[string][]string{
	"scan":    {"scan", "--allow-partial"},
	"explain": {"explain", "CVE-2022-25883"},
	"why":     {"why", "semver"},
}

// withProgressDB adds the database to the arguments; why reads none.
func withProgressDB(command string, args []string, db string) []string {
	args = slices.Clone(args)
	if command != "why" {
		args = append(args, "--db-path", db)
	}
	return args
}

func TestProgressOnlyOnTerminal(t *testing.T) {
	setClock(t, textNow)
	dir, db := progressRepo(t), newTestDB(t, textNow, testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for command, args := range progressCommands {
		for _, output := range []string{"text", "json"} {
			testProgress(t, command+" "+output, dir, append(withProgressDB(command, args, db), "--output", output))
		}
	}
}

func testProgress(t *testing.T, name, dir string, args []string) {
	t.Helper()
	piped := execIn(t, t.Context(), dir, nil, args...)
	if piped.stdout == "" {
		t.Fatalf("%s: no report: %s", name, piped.stderr)
	}
	if strings.ContainsRune(piped.stderr, '\r') || strings.Contains(piped.stderr, "manifests") {
		t.Errorf("%s: progress without a terminal: %q", name, piped.stderr)
	}
	t.Run(name, func(t *testing.T) {
		fakeTerminal(t)
		r := execIn(t, t.Context(), dir, nil, args...)
		if !strings.Contains(r.stderr, "Looking for manifests and lockfiles") {
			t.Errorf("no progress on a terminal: %q", r.stderr)
		}
		// The risk assessment has the time of the run.
		at := regexp.MustCompile(`"evaluated_at": "[^"]*"`)
		if at.ReplaceAllString(r.stdout, "") != at.ReplaceAllString(piped.stdout, "") || r.code != piped.code {
			t.Errorf("exit %d, want %d; the report changed:\n%s", r.code, piped.code, r.stdout)
		}
		if got := visible(r.stderr); got != strings.TrimSuffix(piped.stderr, "\n") {
			t.Errorf("left on the terminal: %q, want %q", got, piped.stderr)
		}
		for name, tt := range map[string]struct {
			env, args []string
		}{
			"--ci":          {nil, []string{"--ci"}},
			"CI=true":       {[]string{"CI=true"}, nil},
			"--quiet":       {nil, []string{"--quiet"}},
			"TERM=dumb":     {[]string{"TERM=dumb"}, nil},
			"log_level env": {[]string{"ANTGUARD_LOG_LEVEL=error"}, nil},
		} {
			r := execIn(t, t.Context(), dir, tt.env, append(slices.Clone(args), tt.args...)...)
			if strings.ContainsRune(r.stderr, '\r') || strings.Contains(r.stderr, "manifests") {
				t.Errorf("%s shows progress: %q", name, r.stderr)
			}
		}
	})
}

// sharedTerminal receives stdout and stderr in the order of the writes.
type sharedTerminal struct {
	mu  sync.Mutex
	out strings.Builder
}

func (s *sharedTerminal) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.Write(p)
}

// TestProgressEndsBeforeReport: the line is gone when the report starts, and
// does not come back.
func TestProgressEndsBeforeReport(t *testing.T) {
	fakeTerminal(t)
	setClock(t, textNow)
	dir, db := progressRepo(t), newTestDB(t, textNow, testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for command, args := range progressCommands {
		var term sharedTerminal
		run(t.Context(), invocation{args: withProgressDB(command, args, db), workdir: dir, stdout: &term, stderr: &term})
		out := term.out.String()
		progress, report := strings.LastIndex(out, "\r"), strings.Index(out, "\n")
		if progress < 0 || report < 0 || progress > report {
			t.Errorf("%s: progress at %d, first line of the report ends at %d:\n%q", command, progress, report, out)
		}
		if first, _, _ := strings.Cut(visible(out), "\n"); strings.Contains(first, "manifests") {
			t.Errorf("%s: the report starts behind the progress line: %q", command, first)
		}
	}
}

// TestScanProgressAndMessages: log messages and errors have lines of their
// own.
func TestScanProgressAndMessages(t *testing.T) {
	fakeTerminal(t)
	dir := progressRepo(t)
	for _, lang := range i18n.Supported() {
		r := scanIn(t, dir, "scan", "--debug", "--lang", lang)
		lines := strings.Split(visible(r.stderr), "\n")
		if len(lines) < 3 {
			t.Errorf("%s: no log messages: %q", lang, r.stderr)
		}
		for i, line := range lines {
			want := "time="
			if i == len(lines)-1 {
				want = "Error: "
			}
			if !strings.HasPrefix(line, want) {
				t.Errorf("%s: line %q does not start with %q", lang, line, want)
			}
		}
	}

	db := filepath.Join(t.TempDir(), "none.sqlite")
	for command, args := range progressCommands {
		args = withProgressDB(command, args, db)
		r := execIn(t, t.Context(), dir, nil, append(slices.Clone(args), "no-such-dir")...)
		if got := visible(r.stderr); r.code != domain.ExitUsage || !strings.HasPrefix(got, "Error: ") {
			t.Errorf("%s: exit %d, stderr %q", command, r.code, got)
		}

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		r = execIn(t, ctx, dir, nil, args...)
		if got := visible(r.stderr); r.code != domain.ExitIncomplete || !strings.HasPrefix(got, "Error: ") || strings.Contains(got, "\n") {
			t.Errorf("%s cancelled: exit %d, stderr %q", command, r.code, got)
		}
	}
}

// TestScanProgressHidesNames: names from the project never reach the
// terminal through the progress line.
func TestScanProgressHidesNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("such file names do not exist on Windows")
	}
	fakeTerminal(t)
	dir := progressRepo(t)
	for i := range 50 {
		d := filepath.Join(dir, "EVIL\x1b[2J\r\u202e"+strings.Repeat("x", i))
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "requirements.txt"), []byte("evil==1.0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db := filepath.Join(t.TempDir(), "none.sqlite")
	for command, args := range progressCommands {
		r := execIn(t, t.Context(), dir, nil, withProgressDB(command, args, db)...)
		if !strings.ContainsRune(r.stderr, '\r') || strings.Contains(r.stderr, "EVIL") || strings.ContainsAny(r.stderr, "\x1b\u202e") {
			t.Errorf("%s: stderr = %q", command, r.stderr)
		}
	}
}

// TestProgressText: a total is only shown when it is known, and every
// message fits on a terminal of 80 columns.
func TestProgressText(t *testing.T) {
	for _, lang := range i18n.Supported() {
		loc, err := i18n.New(lang)
		if err != nil {
			t.Fatal(err)
		}
		a := &app{loc: loc}
		p := new(scanProgress)
		walk := a.progressText(p)
		p.packages.Store(1_000_000)
		match := a.progressText(p)
		p.checking.Store(true)
		check := a.progressText(p)
		if walk == match || match == check || !strings.Contains(walk, "0") || !strings.Contains(match, "1000000") {
			t.Errorf("%s: %q, %q, %q", lang, walk, match, check)
		}
		for _, s := range []string{walk, match, check} {
			if len([]rune(s)) > 65 {
				t.Errorf("%s: %q is too long", lang, s)
			}
		}
		if m := loc.Missing(); len(m) > 0 {
			t.Errorf("%s: missing messages %v", lang, m)
		}
	}
}
