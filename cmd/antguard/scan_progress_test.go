// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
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

func TestScanProgressOnlyOnTerminal(t *testing.T) {
	setClock(t, textNow)
	dir, db := progressRepo(t), newTestDB(t, textNow, testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for _, output := range []string{"text", "json"} {
		args := []string{"scan", "--allow-partial", "--db-path", db, "--output", output}
		piped := execIn(t, t.Context(), dir, nil, args...)
		if strings.ContainsRune(piped.stderr, '\r') || strings.Contains(piped.stderr, "manifests") {
			t.Errorf("progress without a terminal: %q", piped.stderr)
		}
		t.Run(output, func(t *testing.T) {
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
				r := execIn(t, t.Context(), dir, tt.env, append(args, tt.args...)...)
				if strings.ContainsRune(r.stderr, '\r') || strings.Contains(r.stderr, "manifests") {
					t.Errorf("%s shows progress: %q", name, r.stderr)
				}
			}
		})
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

	r := scanIn(t, dir, "scan", "no-such-dir")
	if got := visible(r.stderr); r.code != domain.ExitUsage || !strings.HasPrefix(got, "Error: ") {
		t.Errorf("exit %d, stderr %q", r.code, got)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r = execIn(t, ctx, dir, nil, "scan")
	if got := visible(r.stderr); r.code != domain.ExitIncomplete || !strings.HasPrefix(got, "Error: ") || strings.Contains(got, "\n") {
		t.Errorf("cancelled: exit %d, stderr %q", r.code, got)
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
	r := scanIn(t, dir, "scan", "--allow-partial")
	if strings.Contains(r.stderr, "EVIL") || strings.ContainsAny(r.stderr, "\x1b\u202e") {
		t.Errorf("stderr = %q", r.stderr)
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
