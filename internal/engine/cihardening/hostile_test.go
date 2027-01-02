// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestHostileFiles: a file made to keep the rules busy ends quickly. When it
// is not judged completely, that is an error and never a clean result.
func TestHostileFiles(t *testing.T) {
	const head = "on: [pull_request_target, issues, issue_comment]\npermissions: write-all\n"
	many := strings.Repeat
	var paths strings.Builder
	for i := range 4000 {
		fmt.Fprintf(&paths, "      - uses: actions/checkout@v4\n        with: {path: p%d, ref: '${{ github.event.pull_request.head.sha }}'}\n", i)
	}
	for name, tc := range map[string]struct {
		data    string
		refused bool
	}{
		"env values that use each other": {head + "env:\n  A: '" + many("${{ env.B }}", 3000) + "'\n  B: '" + many("${{ github.event.issue.title }}", 3000) + "'\n" +
			"jobs:\n  a:\n    env: {A: '" + many("${{ env.A }}", 3000) + "'}\n    steps:\n      - run: echo " + many("${{ env.A }}", 3000) + "\n", true},
		"many checkouts": {head + "jobs:\n  a:\n    steps:\n" + paths.String() + many("      - run: echo a; echo b\n", 4000), true},
		"long script":    {head + "jobs:\n  a:\n    steps:\n" + many("      - run: |\n          "+many("echo ${{ github.event.issue.title }} ", 3000)+"\n", 20), true},
		"many lines":     {head + "jobs:\n  a:\n    steps:\n      - run: |\n" + many("          ${{ github.sha }}\n", 200000), true},
		"many shared steps": {head + "jobs:\n  a:\n    steps: &s\n      - run: echo '" + many("x ", 200000) + "${{ github.event.issue.title }}'\n" +
			func() string {
				var b strings.Builder
				for i := range 100 {
					fmt.Fprintf(&b, "  j%d: {steps: *s}\n", i)
				}
				return b.String()
			}(), true},
		"long condition": {head + "jobs:\n  a:\n    steps:\n      - if: " + many("github.actor == 'x' || ", 50000) + "true\n        run: echo\n", false},
		"outputs that use each other": {"on: issue_comment\njobs:\n  a:\n    needs: a\n    outputs: {x: '" + many("${{ needs.a.outputs.x }}", 3000) + "'}\n    steps:\n" +
			many("      - uses: actions/checkout@v4\n        with: {ref: '${{ needs.a.outputs.x }}'}\n", 100), true},
		"commands in texts": {"on: issue_comment\njobs:\n  a:\n    steps:\n      - run: " + many("echo gh pr checkout ; ", 50000) + "\n", false},
		"refs of many fetches": {head + "jobs:\n  a:\n    steps:\n      - run: |\n" + func() string {
			var b strings.Builder
			for i := range 20000 {
				fmt.Fprintf(&b, "          git fetch o pull/%d/head:p%d; git checkout x%d\n", i, i, i)
			}
			return b.String()
		}(), true},
		"deep directories": {head + "jobs:\n  a:\n    steps:\n      - run: " + many("cd a; git -C "+many("b/", 100)+" fetch; ", 5000) + "\n", false},
		"jobs in a chain": {head + "jobs:\n" + func() string {
			var b strings.Builder
			for i := range 1000 {
				fmt.Fprintf(&b, "  j%d: {needs: [j%d, j%d], if: always(), steps: [{run: gh pr checkout 1 && make}]}\n", i, i+1, i+2)
			}
			return b.String()
		}(), false},
		"many checks before steps that always run": {head + "jobs:\n  a:\n    steps:\n" + func() string {
			var b strings.Builder
			for i := range 4000 {
				fmt.Fprintf(&b, "      - {id: c%d, run: gh api permission}\n      - {if: 'always() && steps.c%d.outcome == 1', run: 'echo ${{ github.event.issue.title }}'}\n", i, i)
			}
			return b.String()
		}(), true},
		"many checks before builds that always run": {head + "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v3.0.0\n        with: {ref: '${{ github.event.pull_request.head.sha }}'}\n" + func() string {
			var b strings.Builder
			for i := range 4000 {
				fmt.Fprintf(&b, "      - {id: c%d, run: gh api permission}\n      - {if: 'always() && steps.c%d.outcome == 1', run: make}\n", i, i)
			}
			return b.String()
		}(), true},
		"unnamed checks before steps that always run": {head + "jobs:\n  a:\n    steps:\n" +
			many("      - run: gh api permission\n      - {if: always(), run: 'echo ${{ github.event.issue.title }}'}\n", 4000), false},
		"git words": {head + "jobs:\n  a:\n    steps:\n      - run: " + many("git gh pr ", 100000) + "\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			in := input(t, map[string]string{testFile: tc.data})
			start := time.Now()
			_, err := Check(in, testNow)
			if (err != nil) != tc.refused {
				t.Errorf("err = %v, want an error: %v", err, tc.refused)
			}
			// Normally a second or two. The race detector on a busy machine makes it
			// more than twenty times slower; work that grows with the square of the
			// input takes far longer than this.
			if d := time.Since(start); d > 2*time.Minute {
				t.Errorf("took %s", d)
			}
		})
	}
}
