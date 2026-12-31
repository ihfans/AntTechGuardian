// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
)

// subcommands registers every subcommand. Each lives in its own
// cmd_<name>.go file and exposes one register function.
var subcommands = []func(a *app, root *cobra.Command){
	registerScanCmd,
	registerExplainCmd,
	registerWhyCmd,
	registerVersionCmd,
	registerDBCmd,
	registerCompletionCmd,
	registerHelpCmd,
}

func newRootCmd(a *app) *cobra.Command {
	var showVersion bool
	root := &cobra.Command{
		Use:               "antguard",
		Short:             a.loc.T("root_short"),
		Long:              a.loc.T("root_long"),
		SilenceErrors:     true,
		SilenceUsage:      true,
		Args:              a.noSubcommandArgs,
		PersistentPreRunE: a.setup,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if showVersion {
				return a.printVersion(cmd.OutOrStdout(), outputText)
			}
			// A missing command is a usage error, so scripts that build
			// the command line from empty variables fail loudly.
			_ = a.usage(cmd, cmd.ErrOrStderr())
			return newUsageError(cmd.CommandPath(), a.loc.T("err_missing_command"))
		},
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SuggestionsMinimumDistance = 2

	pf := root.PersistentFlags()
	pf.StringVar(&a.flags.config, "config", "", a.loc.T("flag_config"))
	pf.StringVar(&a.flags.lang, "lang", "", a.loc.T("flag_lang", map[string]any{
		"Languages": strings.Join(i18n.Supported(), ", "),
	}))
	pf.BoolVar(&a.flags.ci, "ci", false, a.loc.T("flag_ci"))
	pf.BoolVar(&a.flags.airgapped, "airgapped", false, a.loc.T("flag_airgapped"))
	pf.BoolVar(&a.flags.noColor, "no-color", false, a.loc.T("flag_no_color"))
	pf.BoolVarP(&a.flags.quiet, "quiet", "q", false, a.loc.T("flag_quiet"))
	pf.BoolVarP(&a.flags.verbose, "verbose", "v", false, a.loc.T("flag_verbose"))
	pf.BoolVar(&a.flags.debug, "debug", false, a.loc.T("flag_debug"))
	root.Flags().BoolVar(&showVersion, "version", false, a.loc.T("flag_version"))

	for _, register := range subcommands {
		register(a, root)
	}

	a.localizeTree(root)
	return root
}

// localizeTree installs localized help, usage and flag error handling on
// every command.
func (a *app) localizeTree(c *cobra.Command) {
	c.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return newUsageError(cmd.CommandPath(), a.loc.T("err_invalid_flag", map[string]any{"Error": a.loc.Err(flagError(err))}))
	})
	c.SetHelpFunc(func(cmd *cobra.Command, _ []string) { a.help(cmd) })
	c.SetUsageFunc(func(cmd *cobra.Command) error { return a.usage(cmd, cmd.OutOrStderr()) })
	c.InitDefaultHelpFlag()
	if f := c.Flags().Lookup("help"); f != nil {
		f.Usage = a.loc.T("flag_help", map[string]any{"Command": c.Name()})
	}
	for _, sub := range c.Commands() {
		a.localizeTree(sub)
	}
}

// flagError returns the errors of the flag parser as messages of the
// catalog.
func flagError(err error) error {
	var (
		unknown *pflag.NotExistError
		missing *pflag.ValueRequiredError
		value   *pflag.InvalidValueError
		syntax  *pflag.InvalidSyntaxError
	)
	// A shorthand is named with the group it stands in: 'z' in -xz.
	group := func(name, shorthands string) map[string]any {
		r, _ := utf8.DecodeRuneInString(name)
		return map[string]any{"Name": strconv.QuoteRune(r), "Group": shorthands}
	}
	switch {
	case errors.As(err, &unknown):
		if s := unknown.GetSpecifiedShortnames(); s != "" {
			return i18n.NewError("flag_err_unknown_shorthand", group(unknown.GetSpecifiedName(), s))
		}
		return i18n.NewError("flag_err_unknown", map[string]any{"Name": unknown.GetSpecifiedName()})
	case errors.As(err, &missing):
		if s := missing.GetSpecifiedShortnames(); s != "" {
			return i18n.NewError("flag_err_no_value_shorthand", group(missing.GetSpecifiedName(), s))
		}
		return i18n.NewError("flag_err_no_value", map[string]any{"Name": missing.GetSpecifiedName()})
	case errors.As(err, &value):
		data := map[string]any{"Value": strconv.Quote(value.GetValue()), "Name": value.GetFlag().Name}
		if value.GetFlag().Value.Type() == "bool" {
			return i18n.NewError("flag_err_bool", data)
		}
		data["Error"] = value.Unwrap()
		return i18n.NewError("flag_err_value", data)
	case errors.As(err, &syntax):
		return i18n.NewError("flag_err_syntax", map[string]any{"Name": strconv.Quote(syntax.GetSpecifiedFlag())})
	}
	return err
}

// noSubcommandArgs rejects positional arguments on commands that only
// group subcommands, reporting unknown commands with suggestions.
func (a *app) noSubcommandArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	err := &usageError{
		msg: a.loc.T("err_unknown_command", map[string]any{
			"Name":    fmt.Sprintf("%q", args[0]),
			"Command": fmt.Sprintf("%q", cmd.CommandPath()),
		}),
		command: cmd.CommandPath(),
	}
	if s := cmd.SuggestionsFor(args[0]); len(s) > 0 {
		err.suggestion = s[0]
	}
	return exitcode.New(domain.ReasonUsageError, err)
}

// noArgs rejects any positional argument.
func (a *app) noArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	return newUsageError(cmd.CommandPath(), a.loc.T("err_no_args", map[string]any{
		"Command": cmd.CommandPath(),
		"Args":    strings.Join(args, " "),
	}))
}

// setup resolves configuration, logging and terminal handling once flags
// are parsed. It runs before every command.
func (a *app) setup(cmd *cobra.Command, _ []string) error {
	flags, err := a.flagOverrides(cmd.Flags())
	if err != nil {
		return err
	}
	src := config.Source{
		File:    a.flags.config,
		Dir:     a.inv.workdir,
		Environ: a.inv.environ,
		Flags:   flags,
	}
	cfg, err := config.Load(src)
	if err != nil {
		return exitcode.New(domain.ReasonConfigInvalid, fmt.Errorf("%s", a.loc.T("err_invalid_config", map[string]any{"Error": a.loc.Err(err)})))
	}
	if cfg.Lang != "" && !i18n.IsSupported(i18n.Normalize(cfg.Lang)) {
		if name := config.Variable(src, config.KeyLang); name != "" {
			return newUsageError(cmd.CommandPath(), a.loc.T("err_unsupported_lang_variable", map[string]any{
				"Variable":  name,
				"Languages": strings.Join(i18n.Supported(), ", "),
			}))
		}
		return newUsageError(cmd.CommandPath(), a.loc.T("err_unsupported_lang", map[string]any{
			"Lang":      fmt.Sprintf("%q", cfg.Lang),
			"Languages": strings.Join(i18n.Supported(), ", "),
		}))
	}
	a.cfg = cfg

	// CI logs are kept free of escape sequences.
	noColor := cfg.NoColor || cfg.CI
	a.colorOut = console.ColorEnabled(a.inv.stdout, noColor, a.inv.getenv)
	a.colorErr = console.ColorEnabled(a.inv.stderr, noColor, a.inv.getenv)

	var level slog.Level
	switch cfg.LogLevel {
	case config.LogError:
		level = slog.LevelError
	case config.LogInfo:
		level = slog.LevelInfo
	case config.LogDebug:
		level = slog.LevelDebug
	default:
		level = slog.LevelWarn
	}
	a.logger = slog.New(slog.NewTextHandler(a.status, &slog.HandlerOptions{Level: level}))
	a.logger.Debug("configuration resolved",
		"file", cfg.File, "lang", a.loc.Lang(), "ci", cfg.CI,
		"color_stdout", a.colorOut, "log_level", cfg.LogLevel)
	a.warnIgnored(cfg.Warnings...)
	return nil
}

// flagOverrides converts explicitly set global flags into configuration
// keys so they take precedence over files and environment variables.
func (a *app) flagOverrides(fs *pflag.FlagSet) (map[string]any, error) {
	out := map[string]any{}
	if fs.Changed("lang") {
		out[config.KeyLang] = a.flags.lang
	}
	if fs.Changed("ci") {
		out[config.KeyCI] = a.flags.ci
	}
	if fs.Changed("airgapped") {
		mode := config.DBModeOnline
		if a.flags.airgapped {
			mode = config.DBModeAirgapped
		}
		out[config.KeyDBMode] = mode
	}
	if fs.Changed(registryLookupFlag) {
		out[config.KeyRegistryLookup] = a.flags.registryLookup
	}
	if fs.Changed("no-color") {
		out[config.KeyNoColor] = a.flags.noColor
	}
	var levels []string
	for _, l := range []struct {
		flag  string
		set   bool
		level string
	}{
		{"quiet", a.flags.quiet, config.LogError},
		{"verbose", a.flags.verbose, config.LogInfo},
		{"debug", a.flags.debug, config.LogDebug},
	} {
		if fs.Changed(l.flag) && l.set {
			levels = append(levels, "--"+l.flag)
			out[config.KeyLogLevel] = l.level
		}
	}
	if len(levels) > 1 {
		return nil, newUsageError("antguard", a.loc.T("err_conflicting_flags", map[string]any{
			"Flags": strings.Join(levels, ", "),
		}))
	}
	return out, nil
}
