// SPDX-License-Identifier: AGPL-3.0-or-later

// Command antguard is the AntTechGuardian command-line interface.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	go func() {
		// After the first signal, restore default handling so a second
		// Ctrl+C terminates immediately even if a command is slow to stop.
		<-ctx.Done()
		stop()
	}()
	wd, _ := os.Getwd()
	code := run(ctx, invocation{
		args:    os.Args[1:],
		environ: os.Environ(),
		workdir: wd,
		stdout:  os.Stdout,
		stderr:  os.Stderr,
	})
	stop()
	os.Exit(int(code))
}
