// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestIsTerminal(t *testing.T) {
	if IsTerminal(&bytes.Buffer{}) {
		t.Error("buffer reported as terminal")
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if IsTerminal(f) {
		t.Error("regular file reported as terminal")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if IsTerminal(w) {
		t.Error("pipe reported as terminal")
	}
}

func TestColorEnabled(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	// Non-terminal output never gets colors.
	if ColorEnabled(&bytes.Buffer{}, false, env(nil)) {
		t.Error("colors enabled for a buffer")
	}
	if ColorEnabled(&bytes.Buffer{}, true, env(nil)) {
		t.Error("colors enabled despite noColor")
	}
	if ColorEnabled(&bytes.Buffer{}, false, env(map[string]string{"TERM": "dumb"})) {
		t.Error("colors enabled for TERM=dumb")
	}
	if got := Red("x"); got != "\x1b[31mx\x1b[0m" {
		t.Errorf("Red = %q", got)
	}
	if got := Yellow("x"); got != "\x1b[33mx\x1b[0m" {
		t.Errorf("Yellow = %q", got)
	}
}
