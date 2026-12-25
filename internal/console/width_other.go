// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix && !windows

package console

import "os"

func terminalWidth(*os.File) (int, bool) { return 0, false }
