// SPDX-License-Identifier: AGPL-3.0-or-later

// Package console decides how antguard writes to a terminal: whether an
// output is interactive, whether ANSI colors may be used, and how a line
// of progress is shown.
package console

import (
	"io"
	"os"
)

// IsTerminal reports whether w is a character device such as a terminal.
// Pipes, regular files and in-memory buffers are not terminals.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// ColorEnabled reports whether ANSI colors may be written to w. Colors are
// disabled when noColor is set, when TERM is "dumb", or when w is not a
// terminal (for example when output is piped).
func ColorEnabled(w io.Writer, noColor bool, getenv func(string) string) bool {
	if noColor || getenv("TERM") == "dumb" {
		return false
	}
	return IsTerminal(w)
}

const (
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
	ansiReset  = "\x1b[0m"
)

// Red wraps s in the ANSI red color.
func Red(s string) string { return ansiRed + s + ansiReset }

// Yellow wraps s in the ANSI yellow color.
func Yellow(s string) string { return ansiYellow + s + ansiReset }
