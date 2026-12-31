// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"strings"
	"testing"
)

func TestRedactName(t *testing.T) {
	for in, want := range map[string]string{
		"string-width": "string-width", "@isaacs/cliui": "@isaacs/cliui", "1.0.0-rc.1": "1.0.0-rc.1",
		"https:u:hunter2@h.example": "...@h.example",
	} {
		if got := redactName(in); got != want {
			t.Errorf("redactName(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"https://u:hunter2@h.example/x.tgz", "https://hunter2@h.example", "//u:hunter2@h", "https://h.example/x?token=hunter2"} {
		if got := redactName(in); strings.Contains(got, "hunter2") {
			t.Errorf("redactName(%q) = %q", in, got)
		}
	}
}
