// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/spf13/pflag"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
)

// invocation is everything a run depends on from the outside world, so
// tests can drive the CLI without touching process state.
type invocation struct {
	args    []string
	environ []string
	workdir string
	stdout  io.Writer
	stderr  io.Writer
}

func (inv invocation) getenv(key string) string {
	val := ""
	for _, kv := range inv.environ {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			val = v
		}
	}
	return val
}

// app is the state shared by all commands of one invocation.
type app struct {
	inv    invocation
	loc    *i18n.Localizer
	cfg    config.Config
	logger *slog.Logger
	// color reports whether ANSI colors may be written to stdout and
	// stderr respectively.
	colorOut, colorErr bool
	// status is the progress line on stderr. Log messages are written
	// through it.
	status *console.Status
	// lookup is set when this command may ask public registries about the
	// packages of the project.
	lookup bool
	// ignored are the settings that have no effect in this run.
	ignored []config.Warning

	flags globalFlags
}

// globalFlags are the persistent flags available on every command.
type globalFlags struct {
	config    string
	lang      string
	ci        bool
	airgapped bool
	// registryLookup is a flag of "antguard scan" only.
	registryLookup bool
	noColor        bool
	quiet          bool
	verbose        bool
	debug          bool
}

// run executes one CLI invocation and returns its exit code.
func run(ctx context.Context, inv invocation) domain.ExitCode {
	lang := resolveLang(inv)
	loc, err := i18n.New(lang)
	if err != nil {
		// The catalogs are embedded; failing to load them is a build defect.
		fmt.Fprintln(inv.stderr, "antguard: internal error:", err)
		return domain.ExitIncomplete
	}
	a := &app{
		inv:    inv,
		loc:    loc,
		cfg:    config.Defaults(),
		logger: slog.New(slog.DiscardHandler),
		status: newStatus(inv.stderr),
	}
	// Until the configuration is resolved, color follows the environment.
	a.colorErr = console.ColorEnabled(inv.stderr, inv.getenv("NO_COLOR") != "", inv.getenv)

	root := newRootCmd(a)
	root.SetArgs(inv.args)
	root.SetOut(inv.stdout)
	root.SetErr(inv.stderr)
	root.SetIn(strings.NewReader(""))

	err = root.ExecuteContext(ctx)
	if err == nil && ctx.Err() != nil {
		// A run that was interrupted never reports success, even if the
		// command returned before noticing the cancellation.
		err = ctx.Err()
	}
	if err == nil {
		return domain.ExitOK
	}
	reason, _ := exitcode.ReasonOf(err)
	a.printError(reason, err)
	return reason.ExitCode()
}

// resolveLang determines the interface language before the command tree
// is built, so help text can be localized. It honours the same precedence
// as the configuration (flag, ANTGUARD_LANG, config file) and falls back to
// the system locale. Invalid input is ignored here and reported later,
// when flags are parsed for real.
func resolveLang(inv invocation) string {
	pre := pflag.NewFlagSet("antguard", pflag.ContinueOnError)
	pre.SetOutput(io.Discard)
	pre.Usage = func() {}
	pre.ParseErrorsAllowlist.UnknownFlagsHandling = pflag.IgnoreUnknownFlag
	file := pre.String("config", "", "")
	lang := pre.String("lang", "", "")
	pre.BoolP("help", "h", false, "")
	_ = pre.Parse(inv.args)

	flags := map[string]any{}
	if pre.Changed("lang") {
		flags[config.KeyLang] = *lang
	}
	asked := config.Language(config.Source{
		File:    *file,
		Dir:     inv.workdir,
		Environ: inv.environ,
		Flags:   flags,
	})
	if asked != "" {
		if l := i18n.Normalize(asked); i18n.IsSupported(l) {
			return l
		}
		return i18n.Default
	}
	return i18n.Detect(inv.getenv)
}

// printError writes a localized error message to stderr.
func (a *app) printError(reason domain.ReasonCode, err error) {
	msg := err.Error()
	if reason == domain.ReasonInterrupted {
		msg = a.loc.T("err_interrupted")
	}
	prefix := a.loc.T("err_prefix")
	if a.colorErr {
		prefix = console.Red(prefix)
	}
	fmt.Fprintln(a.inv.stderr, prefix, msg)
	var ue *usageError
	if errors.As(err, &ue) {
		if ue.suggestion != "" {
			fmt.Fprintln(a.inv.stderr)
			fmt.Fprintln(a.inv.stderr, a.loc.T("err_did_you_mean"))
			fmt.Fprintln(a.inv.stderr, "  "+ue.suggestion)
		}
		fmt.Fprintln(a.inv.stderr, a.loc.T("err_hint_usage", map[string]any{"Command": ue.command}))
	}
}

// usageError is a localized usage error (exit code 2).
type usageError struct {
	msg        string
	command    string
	suggestion string
}

func (e *usageError) Error() string { return e.msg }

// newUsageError returns an exit-code-carrying usage error for command path
// cmdPath.
func newUsageError(cmdPath, msg string) error {
	return exitcode.New(domain.ReasonUsageError, &usageError{msg: msg, command: cmdPath})
}
