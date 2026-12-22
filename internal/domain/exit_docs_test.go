// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"testing"
)

// reasonRow matches a row of the reason code table in the CLI docs, for
// example "| `POLICY_FAIL` | 1 | A policy rule failed. |".
var reasonRow = regexp.MustCompile("(?m)^\\| `([A-Z_]+)` \\| ([0-3]) \\|")

// TestReasonCodeDocs keeps the documented reason code tables identical to
// the code.
func TestReasonCodeDocs(t *testing.T) {
	for _, name := range []string{"cli.md", "cli.id.md"} {
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("..", "..", "docs", name))
			if err != nil {
				t.Fatal(err)
			}
			got := map[ReasonCode]ExitCode{}
			for _, m := range reasonRow.FindAllSubmatch(b, -1) {
				n, _ := strconv.Atoi(string(m[2]))
				if _, dup := got[ReasonCode(m[1])]; dup {
					t.Errorf("%s listed twice", m[1])
				}
				got[ReasonCode(m[1])] = ExitCode(n)
			}
			if want := ReasonCodes(); !reflect.DeepEqual(got, want) {
				t.Errorf("documented reason codes = %v, want %v", got, want)
			}
		})
	}
}
