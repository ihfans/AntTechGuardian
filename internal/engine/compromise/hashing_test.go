// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

func hashTree(t *testing.T) (string, []Indicator) {
	t.Helper()
	dir := t.TempDir()
	// More files than one batch, before and after a subdirectory.
	for i := range 3 * maxBatch {
		for _, sub := range []string{"", "f050x", "f050x/deep/er", "z"} {
			p := filepath.Join(dir, filepath.FromSlash(sub), fmt.Sprintf("f%03d", i))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(fmt.Sprint("content ", i%5)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	sum := sha256.Sum256([]byte("content 3"))
	return dir, []Indicator{{Type: IndicatorHash, Algorithm: "sha256", Digest: hex.EncodeToString(sum[:])}}
}

func TestSearchKeepsTheOrderOfTheWalk(t *testing.T) {
	dir, ind := hashTree(t)
	sum := ind[0].Digest
	var want []string
	err := fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if h := sha256.Sum256(data); hex.EncodeToString(h[:]) == sum {
			want = append(want, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		s, err := search(t.Context(), dir, ind)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.byDigest["sha256:"+sum]; !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		if n := 4 * 3 * maxBatch; s.Files != n || s.Hashed != n || s.Unread != 0 || s.Incomplete {
			t.Fatalf("files %d, hashed %d, unread %d, incomplete %v", s.Files, s.Hashed, s.Unread, s.Incomplete)
		}
	}
}

func TestSearchCountsFilesThatAreTooLarge(t *testing.T) {
	dir, ind := hashTree(t)
	f, err := os.Create(filepath.Join(dir, "large"))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.Truncate(maxSearchFile+1), f.Close()); err != nil {
		t.Fatal(err)
	}
	s, err := search(t.Context(), dir, ind)
	if err != nil || s.Unread != 1 || s.Hashed != s.Files-1 || s.Incomplete {
		t.Fatalf("%+v, %v", s, err)
	}
}

func TestSearchTimeLimit(t *testing.T) {
	dir, ind := hashTree(t)
	defer func(d time.Duration) { searchTime = d }(searchTime)
	for _, d := range []time.Duration{1, time.Millisecond, 3 * time.Millisecond} {
		searchTime = d
		s, err := search(t.Context(), dir, ind)
		if err != nil {
			t.Fatal(err)
		}
		if all := 4 * 3 * maxBatch; !s.Incomplete && s.Hashed != all || s.Hashed+s.Unread > s.Files {
			t.Errorf("%v: files %d, hashed %d, unread %d, incomplete %v", d, s.Files, s.Hashed, s.Unread, s.Incomplete)
		}
	}
	searchTime = 1
	if s, err := search(t.Context(), dir, ind); err != nil || !s.Incomplete {
		t.Errorf("%+v, %v: want an incomplete search", s, err)
	}
}

func TestOpenDirRefusesLinks(t *testing.T) {
	dir, _ := hashTree(t)
	for name, to := range map[string]string{"inside": "z", "outside": t.TempDir()} {
		if err := os.Symlink(to, filepath.Join(dir, name)); err != nil {
			t.Skip("no symbolic links:", err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{"inside", "outside"} {
		if d, err := openDir(root, name); !errors.Is(err, scanner.ErrSymlink) {
			t.Errorf("%s: %v, %v", name, d, err)
		}
	}
	for _, name := range []string{".", "f050x/deep/er"} {
		d, err := openDir(root, name)
		if err != nil {
			t.Fatal(err)
		}
		_ = d.Close()
	}
}
