// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

var completionShells = []string{"bash", "zsh", "fish", "powershell"}

func registerCompletionCmd(a *app, root *cobra.Command) {
	var noDesc bool
	cmd := &cobra.Command{
		Use:       "completion bash|zsh|fish|powershell",
		Short:     a.loc.T("completion_short"),
		Long:      a.loc.T("completion_long", map[string]any{"Command": root.Name()}),
		ValidArgs: completionShells,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return newUsageError(cmd.CommandPath(), a.loc.T("completion_err_shell", map[string]any{
					"Shells": strings.Join(completionShells, ", "),
				}))
			}
			return nil
		},
		DisableFlagsInUseLine: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			w := cmd.OutOrStdout()
			switch args[0] {
			case "bash":
				return cmd.Root().GenBashCompletionV2(w, !noDesc)
			case "zsh":
				if noDesc {
					return cmd.Root().GenZshCompletionNoDesc(w)
				}
				return cmd.Root().GenZshCompletion(w)
			case "fish":
				return cmd.Root().GenFishCompletion(w, !noDesc)
			case "powershell":
				if noDesc {
					return cmd.Root().GenPowerShellCompletion(w)
				}
				return cmd.Root().GenPowerShellCompletionWithDesc(w)
			}
			return newUsageError(cmd.CommandPath(), a.loc.T("err_invalid_arg", map[string]any{
				"Value":     fmt.Sprintf("%q", args[0]),
				"Supported": strings.Join(completionShells, ", "),
			}))
		},
	}
	cmd.Flags().BoolVar(&noDesc, "no-descriptions", false, a.loc.T("completion_flag_no_desc"))
	root.AddCommand(cmd)
}
