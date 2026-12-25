// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"io"
	"os"
)

// defaultWidth is assumed for a terminal that does not know its size, such
// as a serial console.
const defaultWidth = 80

// Width returns the number of columns of the terminal w, and false when w
// is not a terminal. Unlike [IsTerminal] it does not take other character
// devices, such as the null device, for a terminal.
func Width(w io.Writer) (cols int, ok bool) {
	f, isFile := w.(*os.File)
	if !isFile {
		return 0, false
	}
	cols, ok = terminalWidth(f)
	if ok && cols <= 0 {
		cols = defaultWidth
	}
	return cols, ok
}
