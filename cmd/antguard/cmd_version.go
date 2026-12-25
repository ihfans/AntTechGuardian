// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
)

const (
	outputText = "text"
	outputJSON = "json"
)

func registerVersionCmd(a *app, root *cobra.Command) {
	var output string
	cmd := &cobra.Command{
		Use:   "version",
		Short: a.loc.T("version_short"),
		Long:  a.loc.T("version_long"),
		Args:  a.noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.printVersion(cmd.OutOrStdout(), output)
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", outputText, a.loc.T("version_flag_output"))
	_ = cmd.RegisterFlagCompletionFunc("output", cobra.FixedCompletions(
		[]cobra.Completion{outputText, outputJSON}, cobra.ShellCompDirectiveNoFileComp))
	root.AddCommand(cmd)
}

// versionJSON is the machine-readable form of "antguard version". The
// published schema in api/ describes every field; a change here needs the
// same change there.
type versionJSON struct {
	buildinfo.Info
	Attribution attribution.Metadata `json:"attribution"`
}

// printVersion writes build information as localized text or as JSON.
// The JSON field names are stable and never translated. Both forms always
// end with the attribution notice, regardless of --quiet.
func (a *app) printVersion(w io.Writer, output string) error {
	info := buildinfo.Get()
	switch output {
	case outputJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(versionJSON{Info: info, Attribution: attribution.Meta()})
	case outputText:
	default:
		return newUsageError("antguard version", a.loc.T("err_invalid_output", map[string]any{
			"Value":     fmt.Sprintf("%q", output),
			"Supported": outputText + ", " + outputJSON,
		}))
	}

	type field struct{ label, value string }
	fields := []field{{a.loc.T("version_label_version"), info.Version}}
	if info.Commit != "" {
		c := info.Commit
		if info.Modified {
			c += " (" + a.loc.T("version_modified") + ")"
		}
		fields = append(fields, field{a.loc.T("version_label_commit"), c})
	}
	if info.Date != "" {
		fields = append(fields, field{a.loc.T("version_label_built"), info.Date})
	}
	fields = append(fields,
		field{a.loc.T("version_label_go"), info.GoVersion},
		field{a.loc.T("version_label_platform"), info.Platform},
	)
	width := 0
	for _, f := range fields {
		width = max(width, utf8.RuneCountInString(f.label))
	}
	var b strings.Builder
	b.WriteString("AntTechGuardian\n")
	for _, f := range fields {
		pad := width - utf8.RuneCountInString(f.label)
		fmt.Fprintf(&b, "  %s%s : %s\n", f.label, strings.Repeat(" ", pad), f.value)
	}
	b.WriteString("\n" + attribution.Terminal() + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}
