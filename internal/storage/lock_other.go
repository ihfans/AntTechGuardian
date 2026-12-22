// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package storage

import "os"

// tryLockFile is a no-op on platforms without a supported file lock
// (antguard is released for Linux, macOS and Windows only). Concurrent
// updates are not prevented there.
func tryLockFile(*os.File) (bool, error) { return true, nil }

func unlockFile(*os.File) error { return nil }

func isInUse(error) bool { return false }
