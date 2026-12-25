// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package console

import (
	"os"

	"golang.org/x/sys/unix"
)

func terminalWidth(f *os.File) (int, bool) {
	size, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0, false
	}
	return int(size.Col), true
}
