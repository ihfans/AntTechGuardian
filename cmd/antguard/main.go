// SPDX-License-Identifier: AGPL-3.0-or-later

// Command antguard is the AntTechGuardian command-line interface.
//
// The full command tree is still being built; this entry point currently
// reports build information only.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
)

// Exit codes shared by every antguard command.
const (
	exitOK    = 0
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(stdout, buildinfo.Get().String())
		return exitOK
	}
	fmt.Fprintln(stderr, "usage: antguard version")
	return exitUsage
}
