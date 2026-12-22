// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// help prints the long description of cmd followed by its usage.
func (a *app) help(cmd *cobra.Command) {
	w := cmd.OutOrStdout()
	desc := cmd.Long
	if desc == "" {
		desc = cmd.Short
	}
	if desc != "" {
		fmt.Fprintln(w, strings.TrimRight(desc, "\n"))
		fmt.Fprintln(w)
	}
	_ = a.usage(cmd, w)
}

// usage writes a localized usage summary for cmd. It mirrors the layout of
// cobra's default template, with every fixed string taken from the
// catalog.
func (a *app) usage(cmd *cobra.Command, w io.Writer) error {
	var b strings.Builder
	b.WriteString(a.loc.T("usage_heading"))
	if cmd.Runnable() {
		b.WriteString("\n  " + a.useLine(cmd))
	}
	if cmd.HasAvailableSubCommands() {
		b.WriteString("\n  " + cmd.CommandPath() + " " + a.loc.T("usage_command_arg"))
	}
	if len(cmd.Aliases) > 0 {
		b.WriteString("\n\n" + a.loc.T("usage_aliases") + "\n  " + cmd.NameAndAliases())
	}
	if cmd.HasExample() {
		b.WriteString("\n\n" + a.loc.T("usage_examples") + "\n" + cmd.Example)
	}
	if cmd.HasAvailableSubCommands() {
		b.WriteString("\n\n" + a.loc.T("usage_commands"))
		width := 0
		for _, sub := range cmd.Commands() {
			if sub.IsAvailableCommand() || sub.Name() == "help" {
				width = max(width, len(sub.Name()))
			}
		}
		for _, sub := range cmd.Commands() {
			if sub.IsAvailableCommand() || sub.Name() == "help" {
				fmt.Fprintf(&b, "\n  %-*s  %s", width, sub.Name(), sub.Short)
			}
		}
	}
	if cmd.HasAvailableLocalFlags() {
		b.WriteString("\n\n" + a.loc.T("usage_flags") + "\n" + a.flagUsages(cmd.LocalFlags()))
	}
	if cmd.HasAvailableInheritedFlags() {
		b.WriteString("\n\n" + a.loc.T("usage_global_flags") + "\n" + a.flagUsages(cmd.InheritedFlags()))
	}
	if cmd.HasAvailableSubCommands() {
		b.WriteString("\n\n" + a.loc.T("usage_more", map[string]any{"Command": cmd.CommandPath()}))
	}
	b.WriteString("\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// useLine is cobra's UseLine with a localized flags placeholder.
func (a *app) useLine(cmd *cobra.Command) string {
	line := cmd.Use
	if cmd.HasParent() {
		line = cmd.Parent().CommandPath() + " " + line
	}
	if cmd.HasAvailableFlags() && !cmd.DisableFlagsInUseLine {
		line += " " + a.loc.T("usage_flags_arg")
	}
	return line
}

// flagUsages formats a flag set like pflag's FlagUsages, with a localized
// default value note.
func (a *app) flagUsages(fs *pflag.FlagSet) string {
	type row struct{ left, right string }
	var rows []row
	width := 0
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		left := "      --" + f.Name
		if f.Shorthand != "" && f.ShorthandDeprecated == "" {
			left = "  -" + f.Shorthand + ", --" + f.Name
		}
		varname, usage := pflag.UnquoteUsage(f)
		if varname != "" {
			left += " " + varname
		}
		if f.NoOptDefVal != "" && f.Value.Type() != "bool" {
			left += fmt.Sprintf("[=%q]", f.NoOptDefVal)
		}
		if def := defaultValue(f); def != "" {
			usage += " " + a.loc.T("flag_default", map[string]any{"Value": def})
		}
		if f.Deprecated != "" {
			usage += " " + a.loc.T("flag_deprecated", map[string]any{"Message": f.Deprecated})
		}
		width = max(width, utf8.RuneCountInString(left))
		rows = append(rows, row{left, usage})
	})
	var b strings.Builder
	for i, r := range rows {
		if i > 0 {
			b.WriteString("\n")
		}
		pad := width - utf8.RuneCountInString(r.left)
		b.WriteString(r.left + strings.Repeat(" ", pad) + "   " + r.right)
	}
	return b.String()
}

// defaultValue returns the default worth showing in help, or "".
func defaultValue(f *pflag.Flag) string {
	switch f.Value.Type() {
	case "bool":
		if f.DefValue == "false" {
			return ""
		}
	case "string":
		if f.DefValue == "" {
			return ""
		}
		return fmt.Sprintf("%q", f.DefValue)
	case "stringSlice", "stringArray":
		if f.DefValue == "[]" {
			return ""
		}
	default:
		if f.DefValue == "" || f.DefValue == "0" {
			return ""
		}
	}
	return f.DefValue
}
