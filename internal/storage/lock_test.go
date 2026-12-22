// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"testing"
)

func TestLockContention(t *testing.T) {
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	first, err := TryLock(db)
	if err != nil {
		t.Fatal(err)
	}
	if first.Path() != db {
		t.Errorf("Path() = %q", first.Path())
	}
	// A second holder, even in the same process, is refused at once.
	if l, err := TryLock(db); !errors.Is(err, ErrLocked) {
		_ = l.Unlock()
		t.Fatalf("second lock: %v", err)
	}
	// Another database is independent.
	other, err := TryLock(filepath.Join(t.TempDir(), "vulndb.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	_ = other.Unlock()

	if err := first.Unlock(); err != nil {
		t.Fatal(err)
	}
	if err := first.Unlock(); err != nil {
		t.Errorf("second Unlock: %v", err)
	}
	again, err := TryLock(db)
	if err != nil {
		t.Fatalf("lock after unlock: %v", err)
	}
	_ = again.Unlock()
}

func TestLockMissingDirectory(t *testing.T) {
	if _, err := TryLock(filepath.Join(t.TempDir(), "nope", "vulndb.sqlite")); err == nil || errors.Is(err, ErrLocked) {
		t.Errorf("lock in a missing directory: %v", err)
	}
}

// TestLockHelperProcess holds the lock named by the environment until its
// standard input closes. It is run as a child process by
// TestLockAcrossProcesses and does nothing otherwise.
func TestLockHelperProcess(t *testing.T) {
	db := os.Getenv("ANTGUARD_TEST_LOCK_DB")
	if db == "" {
		t.Skip("helper process")
	}
	l, err := TryLock(db)
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	fmt.Println("locked")
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = l.Unlock()
	os.Exit(0)
}

func TestLockAcrossProcesses(t *testing.T) {
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	cmd := osexec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLockHelperProcess$") // #nosec G204 -- the test binary itself
	cmd.Env = append(os.Environ(), "ANTGUARD_TEST_LOCK_DB="+db)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "locked\n" {
		_ = stdin.Close()
		_ = cmd.Wait()
		t.Fatalf("helper: %q, %v", line, err)
	}
	if l, err := TryLock(db); !errors.Is(err, ErrLocked) {
		_ = l.Unlock()
		t.Errorf("lock held by another process was granted: %v", err)
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	// The lock is released when its holder exits.
	l, err := TryLock(db)
	if err != nil {
		t.Fatalf("lock after the holder exited: %v", err)
	}
	_ = l.Unlock()
}
