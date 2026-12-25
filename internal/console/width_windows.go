// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"os"

	"golang.org/x/sys/windows"
)

func terminalWidth(f *os.File) (int, bool) {
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(windows.Handle(f.Fd()), &info); err != nil {
		return 0, false
	}
	// The buffer can be wider than the window; lines wrap at the buffer.
	return int(info.Size.X), true
}
