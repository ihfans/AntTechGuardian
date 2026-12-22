// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// registerHelpCmd replaces cobra's built-in help command with a localized
// one.
func registerHelpCmd(a *app, root *cobra.Command) {
	help := &cobra.Command{
		Use:   "help [command]",
		Short: a.loc.T("help_short"),
		Long:  a.loc.T("help_long", map[string]any{"Command": root.Name()}),
		ValidArgsFunction: func(c *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
			target, _, err := c.Root().Find(args)
			if err != nil || target == nil {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			var out []cobra.Completion
			for _, sub := range target.Commands() {
				if sub.IsAvailableCommand() && strings.HasPrefix(sub.Name(), toComplete) {
					out = append(out, cobra.CompletionWithDesc(sub.Name(), sub.Short))
				}
			}
			return out, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(c *cobra.Command, args []string) error {
			target, rest, err := c.Root().Find(args)
			if err != nil || target == nil || len(rest) > 0 {
				return newUsageError(c.CommandPath(), a.loc.T("help_unknown_topic", map[string]any{
					"Topic": fmt.Sprintf("%q", strings.Join(args, " ")),
				}))
			}
			a.help(target)
			return nil
		},
	}
	root.SetHelpCommand(help)
	// Added now (cobra would add it lazily) so localizeTree reaches it.
	root.AddCommand(help)
}
