// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
)

type result struct {
	code           domain.ExitCode
	stdout, stderr string
}

// exec runs the CLI in an isolated environment: an empty working directory
// and only the given environment variables.
func exec(t *testing.T, environ []string, args ...string) result {
	t.Helper()
	return execIn(t, context.Background(), t.TempDir(), environ, args...)
}

func execIn(t *testing.T, ctx context.Context, dir string, environ []string, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(ctx, invocation{args: args, environ: environ, workdir: dir, stdout: &out, stderr: &errOut})
	checkOutputSchema(t, args, out.String())
	return result{code: code, stdout: out.String(), stderr: errOut.String()}
}

func TestVersionText(t *testing.T) {
	tests := []struct {
		name    string
		environ []string
		args    []string
		want    []string
	}{
		{"english default", nil, []string{"version"}, []string{"AntTechGuardian\n", "Version", "Go version", "Platform"}},
		{"root flag", nil, []string{"--version"}, []string{"AntTechGuardian\n", "Version"}},
		{"indonesian flag", nil, []string{"version", "--lang", "id"}, []string{"AntTechGuardian\n", "Versi ", "Versi Go", "Platform"}},
		{"indonesian LANG", []string{"LANG=id_ID.UTF-8"}, []string{"version"}, []string{"Versi Go"}},
		{"flag before command", []string{"LANG=id_ID.UTF-8"}, []string{"--lang=en", "version"}, []string{"Go version"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := exec(t, tt.environ, tt.args...)
			if r.code != domain.ExitOK {
				t.Fatalf("exit %d, stderr: %s", r.code, r.stderr)
			}
			for _, w := range tt.want {
				if !strings.Contains(r.stdout, w) {
					t.Errorf("stdout missing %q:\n%s", w, r.stdout)
				}
			}
			if !strings.Contains(r.stdout, buildinfo.Get().Version) {
				t.Errorf("stdout lacks the version number:\n%s", r.stdout)
			}
			if r.stderr != "" {
				t.Errorf("unexpected stderr: %s", r.stderr)
			}
		})
	}
}

func TestVersionJSON(t *testing.T) {
	for _, lang := range i18n.Supported() {
		r := exec(t, nil, "version", "--output", "json", "--lang", lang)
		if r.code != domain.ExitOK {
			t.Fatalf("exit %d: %s", r.code, r.stderr)
		}
		var got map[string]any
		if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
			t.Fatalf("invalid JSON %q: %v", r.stdout, err)
		}
		// Field names are a stable machine contract, independent of language.
		for _, k := range []string{"version", "go_version", "platform"} {
			if _, ok := got[k]; !ok {
				t.Errorf("lang %s: JSON lacks %q: %s", lang, k, r.stdout)
			}
		}
	}
}

func TestExitCodes(t *testing.T) {
	dir := t.TempDir()
	badConfig := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badConfig, []byte("lang: [oops\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		environ []string
		args    []string
		want    domain.ExitCode
		stderr  string
	}{
		{"version", nil, []string{"version"}, domain.ExitOK, ""},
		{"help", nil, []string{"--help"}, domain.ExitOK, ""},
		{"help command", nil, []string{"help", "version"}, domain.ExitOK, ""},
		{"no command", nil, nil, domain.ExitUsage, "no command given"},
		{"unknown command", nil, []string{"scna"}, domain.ExitUsage, `unknown command "scna"`},
		{"suggestion", nil, []string{"versio"}, domain.ExitUsage, "Did you mean this?\n  version"},
		{"unknown flag", nil, []string{"version", "--bogus"}, domain.ExitUsage, "invalid flag"},
		{"extra argument", nil, []string{"version", "extra"}, domain.ExitUsage, "does not accept arguments"},
		{"bad output", nil, []string{"version", "-o", "xml"}, domain.ExitUsage, `invalid output format "xml"`},
		{"unsupported lang flag", nil, []string{"version", "--lang", "fr"}, domain.ExitUsage, `unsupported language "fr"`},
		{"unsupported lang env", []string{"ANTGUARD_LANG=xx"}, []string{"version"}, domain.ExitUsage, "unsupported language"},
		{"conflicting log flags", nil, []string{"version", "-q", "--debug"}, domain.ExitUsage, "--quiet, --debug"},
		{"missing config", nil, []string{"version", "--config", filepath.Join(dir, "none.yaml")}, domain.ExitUsage, "invalid configuration"},
		{"invalid config", nil, []string{"version", "--config", badConfig}, domain.ExitUsage, "bad.yaml"},
		{"invalid env value", []string{"ANTGUARD_LOG_LEVEL=loud"}, []string{"version"}, domain.ExitUsage, "log_level"},
		{"unknown help topic", nil, []string{"help", "nope"}, domain.ExitUsage, "unknown help topic"},
		{"completion without shell", nil, []string{"completion"}, domain.ExitUsage, "exactly one shell"},
		{"completion bad shell", nil, []string{"completion", "tcsh"}, domain.ExitUsage, `invalid argument "tcsh"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := exec(t, tt.environ, tt.args...)
			if r.code != tt.want {
				t.Fatalf("exit %d, want %d\nstderr: %s", r.code, tt.want, r.stderr)
			}
			if tt.stderr != "" && !strings.Contains(r.stderr, tt.stderr) {
				t.Errorf("stderr missing %q:\n%s", tt.stderr, r.stderr)
			}
			// Configuration errors are reported without the --help hint.
			if tt.want == domain.ExitUsage && !strings.Contains(r.stderr, "invalid configuration") &&
				!strings.Contains(r.stderr, "--help' for usage") {
				t.Errorf("usage error without hint:\n%s", r.stderr)
			}
			if strings.Contains(r.stderr, "\x1b[") {
				t.Errorf("ANSI escape written to a non-terminal:\n%q", r.stderr)
			}
		})
	}
}

func TestInterruptedRunIsIncomplete(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := execIn(t, ctx, t.TempDir(), nil, "version")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("exit %d, want %d", r.code, domain.ExitIncomplete)
	}
	if !strings.Contains(r.stderr, "interrupted") {
		t.Errorf("stderr = %q", r.stderr)
	}
	r = execIn(t, ctx, t.TempDir(), []string{"LANG=id_ID.UTF-8"}, "version")
	if !strings.Contains(r.stderr, "dibatalkan") {
		t.Errorf("interrupt message not localized: %q", r.stderr)
	}
}

func TestLanguageSelection(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, config.DefaultFile), []byte("lang: id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		dir     string
		environ []string
		args    []string
		want    string // a heading proving the language
	}{
		{"fallback english", "", nil, nil, "Usage:"},
		{"C locale", "", []string{"LANG=C"}, nil, "Usage:"},
		{"unsupported locale falls back", "", []string{"LANG=fr_FR.UTF-8"}, nil, "Usage:"},
		{"LANG", "", []string{"LANG=id_ID.UTF-8"}, nil, "Penggunaan:"},
		{"LC_ALL wins over LANG", "", []string{"LANG=id_ID.UTF-8", "LC_ALL=en_US.UTF-8"}, nil, "Usage:"},
		{"LC_MESSAGES", "", []string{"LANG=en_US.UTF-8", "LC_MESSAGES=id_ID"}, nil, "Penggunaan:"},
		{"ANTGUARD_LANG wins over LANG", "", []string{"LANG=en_US.UTF-8", "ANTGUARD_LANG=id"}, nil, "Penggunaan:"},
		{"flag wins over ANTGUARD_LANG", "", []string{"ANTGUARD_LANG=id"}, []string{"--lang", "en"}, "Usage:"},
		{"config file", dir, []string{"LANG=en_US.UTF-8"}, nil, "Penggunaan:"},
		{"env wins over config file", dir, []string{"ANTGUARD_LANG=en"}, nil, "Usage:"},
		{"flag after help", "", nil, []string{"--help", "--lang", "id"}, "Penggunaan:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := tt.dir
			if d == "" {
				d = t.TempDir()
			}
			r := execIn(t, context.Background(), d, tt.environ, append(tt.args, "--help")...)
			if r.code != domain.ExitOK {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			if !strings.HasPrefix(stripDescription(r.stdout), tt.want) {
				t.Errorf("help not in expected language, want %q:\n%s", tt.want, r.stdout)
			}
		})
	}
}

// stripDescription drops the description paragraph(s) before the usage
// heading.
func stripDescription(help string) string {
	for _, h := range []string{"Usage:", "Penggunaan:"} {
		if i := strings.Index(help, h); i >= 0 {
			return help[i:]
		}
	}
	return help
}

func TestCompletionScripts(t *testing.T) {
	for _, shell := range completionShells {
		for _, extra := range [][]string{nil, {"--no-descriptions"}} {
			r := exec(t, nil, append([]string{"completion", shell}, extra...)...)
			if r.code != domain.ExitOK {
				t.Fatalf("%s: exit %d: %s", shell, r.code, r.stderr)
			}
			if !strings.Contains(r.stdout, "antguard") || len(r.stdout) < 500 {
				t.Errorf("%s: suspicious completion script (%d bytes)", shell, len(r.stdout))
			}
		}
	}
	// Dynamic completion goes through cobra's hidden __complete command and
	// returns localized descriptions.
	r := exec(t, []string{"LANG=id_ID.UTF-8"}, "__complete", "ver")
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "version\tTampilkan informasi versi") {
		t.Errorf("__complete: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	r = exec(t, nil, "__complete", "version", "--output", "")
	if !strings.Contains(r.stdout, "json") {
		t.Errorf("--output completion lacks json: %q", r.stdout)
	}
}

func TestLogging(t *testing.T) {
	r := exec(t, nil, "version", "--debug")
	if r.code != domain.ExitOK || !strings.Contains(r.stderr, "configuration resolved") {
		t.Errorf("--debug did not log: exit %d stderr %q", r.code, r.stderr)
	}
	r = exec(t, []string{"ANTGUARD_LOG_LEVEL=debug"}, "version", "-q")
	if r.code != domain.ExitOK || r.stderr != "" {
		t.Errorf("-q should override ANTGUARD_LOG_LEVEL: exit %d stderr %q", r.code, r.stderr)
	}
	r = exec(t, []string{"CI=true"}, "version", "--debug")
	if !strings.Contains(r.stderr, "ci=true") {
		t.Errorf("CI=true not detected: %q", r.stderr)
	}
	r = exec(t, []string{"CI=true"}, "version", "--debug", "--ci=false")
	if !strings.Contains(r.stderr, "ci=false") {
		t.Errorf("--ci=false should override CI=true: %q", r.stderr)
	}
}

// TestHelpFullyLocalized renders help for every command in every official
// language and fails if any message is missing from a catalog or if
// English text leaks into a translated help page.
func TestHelpFullyLocalized(t *testing.T) {
	english := []string{"Usage:", "Flags:", "Available Commands", "help for", "Global Flags"}
	for _, lang := range i18n.Supported() {
		loc, err := i18n.New(lang)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		a := &app{inv: invocation{stdout: &out, stderr: &out}, loc: loc}
		root := newRootCmd(a)
		root.SetOut(&out)
		var walk func(c *cobra.Command)
		walk = func(c *cobra.Command) {
			out.Reset()
			a.help(c)
			if lang != "en" {
				for _, e := range english {
					if strings.Contains(out.String(), e) {
						t.Errorf("%s: %q help contains English %q:\n%s", lang, c.CommandPath(), e, out.String())
					}
				}
			}
			for _, sub := range c.Commands() {
				walk(sub)
			}
		}
		walk(root)
		if m := loc.Missing(); len(m) > 0 {
			t.Errorf("%s: messages missing from the catalog: %v", lang, m)
		}
	}
}

// TestMessageIDsExist checks every message ID referenced from this package
// against the English catalog; the catalog parity test then guarantees the
// other languages.
func TestMessageIDsExist(t *testing.T) {
	loc, err := i18n.New("en")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`loc\.T\("([a-z0-9_]+)"`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			seen++
			_ = loc.T(m[1], map[string]any{})
		}
	}
	if seen < 30 {
		t.Fatalf("only %d message references found; is the pattern still right?", seen)
	}
	if m := loc.Missing(); len(m) > 0 {
		t.Errorf("message IDs used in code but missing from locales/en: %v", m)
	}
}
