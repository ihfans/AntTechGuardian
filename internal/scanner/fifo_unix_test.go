// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package scanner

import (
	"errors"
	"io/fs"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestSpecialFilesAreNotOpened checks that a named pipe disguised as a
// lockfile is neither parsed nor opened (opening a pipe would block).
func TestSpecialFilesAreNotOpened(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"ok/fake.lock": "a@1.0.0\n"}, temprepo.Options{})
	if err := syscall.Mkfifo(filepath.Join(dir, "fake.lock"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	fsys := openRoot(t, dir)
	if _, err := fsys.Open("fake.lock"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("Open(fifo) err = %v, want ErrNotRegular", err)
	}
	res := runScan(t, dir, newSpy(fs.ReadFile), Options{})
	if len(res.Coverage.Files) != 1 || res.Coverage.Files[0].Path != "ok/fake.lock" {
		t.Errorf("coverage = %+v", res.Coverage.Files)
	}
	if skips(res)["fake.lock"] != SkipNotRegular {
		t.Errorf("skipped = %+v, want fake.lock as not_regular", res.Skipped)
	}
}
