// SPDX-License-Identifier: AGPL-3.0-or-later

package gitrepo

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/testutil/gitfixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

var day = time.Date(2025, 9, 1, 12, 0, 0, 0, time.UTC)

func open(t *testing.T, dir string) *Repo {
	t.Helper()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func headCommit(r *Repo) (*Commit, error) {
	h, err := r.Head()
	if err != nil {
		return nil, err
	}
	return r.Commit(context.Background(), h)
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	if !temprepo.GitAvailable() {
		t.Skip("git is not installed")
	}
	if err := temprepo.Git(dir, args...); err != nil {
		t.Fatal(err)
	}
}

func bigFile(changed int) string {
	var b strings.Builder
	for i := range 3000 {
		if i == changed {
			fmt.Fprintf(&b, "changed line %d\n", i)
		}
		fmt.Fprintf(&b, "line %d of the file\n", i)
	}
	return b.String()
}

// history writes 12 commits that change one large file.
func history(t *testing.T, dir string) (*gitfixture.Repo, []string) {
	fx := gitfixture.Init(t, dir)
	var commits []string
	for i := range 12 {
		var parents []string
		if i > 0 {
			parents = commits[i-1 : i]
		}
		commits = append(commits, fx.Commit(day.AddDate(0, 0, i), map[string]string{
			"big.txt": bigFile(i * 200), "sub/dir/f.txt": fmt.Sprint(i),
		}, parents...))
	}
	return fx, commits
}

func checkHistory(t *testing.T, dir string, commits []string) {
	t.Helper()
	r := open(t, dir)
	c, err := headCommit(r)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(commits) - 1; i >= 0; i-- {
		if c.Hash.String() != commits[i] || !c.Committed.Equal(day.AddDate(0, 0, i)) {
			t.Fatalf("commit %d = %+v", i, c)
		}
		fsys := r.TreeFS(t.Context(), c.Tree)
		if got, err := fs.ReadFile(fsys, "big.txt"); err != nil || string(got) != bigFile(i*200) {
			t.Fatalf("commit %d: big.txt differs, err %v", i, err)
		}
		if got, err := fs.ReadFile(fsys, "sub/dir/f.txt"); err != nil || string(got) != fmt.Sprint(i) {
			t.Fatalf("commit %d: f.txt = %q, %v", i, got, err)
		}
		if i > 0 {
			if c, err = r.Commit(t.Context(), c.Parents[0]); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestReadLooseObjects(t *testing.T) {
	dir := t.TempDir()
	_, commits := history(t, dir)
	checkHistory(t, dir, commits)
}

// TestReadPacks reads what the real git writes: offset deltas, reference
// deltas and packed references.
func TestReadPacks(t *testing.T) {
	for _, ofs := range []string{"true", "false"} {
		t.Run("ofs-delta="+ofs, func(t *testing.T) {
			dir := t.TempDir()
			_, commits := history(t, dir)
			git(t, dir, "-c", "repack.useDeltaBaseOffset="+ofs, "repack", "-adfq", "--depth=50")
			git(t, dir, "pack-refs", "--all")
			git(t, dir, "prune-packed", "-q")
			if m, _ := filepath.Glob(filepath.Join(dir, ".git", "objects", "??")); len(m) != 0 {
				t.Fatalf("loose objects left: %v", m)
			}
			checkHistory(t, dir, commits)
		})
	}
}

func TestTreeFS(t *testing.T) {
	dir := t.TempDir()
	gitfixture.Init(t, dir).Commit(day, map[string]string{"a.txt": "a", "sub/b.txt": "bb", "sub/deep/c.txt": ""})
	r := open(t, dir)
	c, err := headCommit(r)
	if err != nil {
		t.Fatal(err)
	}
	fsys := r.TreeFS(t.Context(), c.Tree)
	if got, err := fs.Glob(fsys, "sub/*.txt"); err != nil || len(got) != 1 {
		t.Errorf("Glob = %v, %v", got, err)
	}
	if _, err := fs.Stat(fsys, "none"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat(none) = %v", err)
	}
	if _, err := fsys.Open("../x"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("Open(../x) = %v", err)
	}
	reads := fsys.Reads()
	if sig, ok := reads["none"]; !ok || sig != "" {
		t.Errorf("a missing file is not recorded: %v", reads)
	}
	if reads["sub"] == "" {
		t.Errorf("a listed directory is not recorded: %v", reads)
	}
}

func TestOpenRefuses(t *testing.T) {
	outside := t.TempDir()
	gitfixture.Init(t, outside).Commit(day, map[string]string{"a": "secret"})

	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  error
	}{
		{"nothing", func(*testing.T, string) {}, ErrNotRepository},
		{"git file", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, ".git"), []byte("gitdir: "+filepath.Join(outside, ".git")), 0o600); err != nil {
				t.Fatal(err)
			}
		}, ErrGitFile},
		{"symlinked .git", func(t *testing.T, dir string) {
			if err := os.Symlink(filepath.Join(outside, ".git"), filepath.Join(dir, ".git")); err != nil {
				t.Skip(err)
			}
		}, ErrUnsupported},
		{"symlinked objects", func(t *testing.T, dir string) {
			h := gitfixture.Init(t, outside).Commit(day, map[string]string{"a": "secret"})
			gitfixture.Init(t, dir).Write("refs/heads/main", h)
			objects := filepath.Join(dir, ".git", "objects")
			if err := os.Remove(objects); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outside, ".git", "objects"), objects); err != nil {
				t.Skip(err)
			}
		}, ErrUnsupported},
		{"alternates", func(t *testing.T, dir string) {
			h := gitfixture.Init(t, outside).Commit(day, map[string]string{"a": "secret"})
			fx := gitfixture.Init(t, dir)
			fx.Write("refs/heads/main", h)
			fx.Write("objects/info/alternates", filepath.Join(outside, ".git", "objects")+"\n")
		}, ErrMissing},
		{"commondir", func(t *testing.T, dir string) {
			gitfixture.Init(t, dir).Write("commondir", outside)
		}, ErrUnsupported},
		{"reftable", func(t *testing.T, dir string) {
			gitfixture.Init(t, dir).Write("reftable/tables.list", "")
		}, ErrUnsupported},
		{"no commits", func(t *testing.T, dir string) { gitfixture.Init(t, dir) }, ErrNoCommits},
		{"sha256", func(t *testing.T, dir string) {
			gitfixture.Init(t, dir).Write("refs/heads/main", strings.Repeat("ab", 32))
		}, ErrUnsupported},
		{"reference outside refs", func(t *testing.T, dir string) {
			gitfixture.Init(t, dir).Write("HEAD", "ref: ../../secret")
		}, ErrCorrupt},
		{"reference with dots", func(t *testing.T, dir string) {
			gitfixture.Init(t, dir).Write("HEAD", "ref: refs/../../../secret")
		}, ErrCorrupt},
		{"reference loop", func(t *testing.T, dir string) {
			gitfixture.Init(t, dir).Write("refs/heads/main", "ref: refs/heads/main")
		}, ErrCorrupt},
		{"damaged object", func(t *testing.T, dir string) {
			fx := gitfixture.Init(t, dir)
			good := fx.Commit(day, map[string]string{"a": "1"})
			other := fx.Commit(day.AddDate(1, 0, 0), map[string]string{"a": "2"})
			data, err := os.ReadFile(fx.ObjectPath(other))
			if err != nil {
				t.Fatal(err)
			}
			fx.Write("objects/"+good[:2]+"/"+good[2:], string(data))
			fx.Write("refs/heads/main", good)
		}, ErrCorrupt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)
			r, err := Open(dir)
			if err == nil {
				defer r.Close()
				_, err = headCommit(r)
			}
			if !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestLimitsAndCancellation(t *testing.T) {
	dir := t.TempDir()
	fx := gitfixture.Init(t, dir)
	fx.Commit(day, map[string]string{"bomb": strings.Repeat("0", 5<<20)})
	r := open(t, dir)
	c, err := headCommit(r)
	if err != nil {
		t.Fatal(err)
	}
	r.maxObject = 1 << 20
	if _, err := fs.ReadFile(r.TreeFS(t.Context(), c.Tree), "bomb"); !errors.Is(err, ErrLimit) {
		t.Errorf("large object: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := fs.ReadFile(r.TreeFS(ctx, c.Tree), "bomb"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	r.budget = 10
	if _, err := r.Commit(t.Context(), c.Hash); !errors.Is(err, ErrLimit) {
		t.Errorf("budget: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit(t.Context(), c.Hash); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("closed: %v", err)
	}
}

func FuzzApplyDelta(f *testing.F) {
	base := []byte("the quick brown fox")
	f.Add(base, []byte{19, 5, 0x90, 5})
	f.Add(base, []byte{19, 3, 3, 'a', 'b', 'c'})
	f.Add(base, []byte{19, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x80})
	f.Fuzz(func(t *testing.T, base, delta []byte) {
		size, err := deltaSize(base, delta)
		if err != nil {
			return
		}
		out, err := applyDelta(base, delta, size)
		if err == nil && int64(len(out)) != size {
			t.Errorf("result has %d bytes, want %d", len(out), size)
		}
	})
}

func FuzzParseObjects(f *testing.F) {
	h := strings.Repeat("a", 40)
	f.Add([]byte("tree " + h + "\nparent " + h + "\nauthor a <a> 1 +0000\ncommitter a <a> 1 +0000\n\nm"))
	f.Add([]byte("100644 a\x00" + strings.Repeat("x", 20)))
	f.Fuzz(func(t *testing.T, data []byte) {
		if c, err := parseCommit(data); err == nil && (c.Committed.IsZero() || c.Committed.Year() > 9999) {
			t.Errorf("commit time %v", c.Committed)
		}
		es, err := parseTree(data)
		for _, e := range es {
			if err == nil && e.name == "" {
				t.Error("tree entry without a name")
			}
		}
	})
}

// FuzzPack reads all objects of a pack whose bytes and index are damaged.
func FuzzPack(f *testing.F) {
	f.Add([]byte("\x31x\x9c\x03\x00\x00\x00\x00\x01"), uint32(12))
	f.Add([]byte("\x65\x01x\x9c"), uint32(13))
	f.Fuzz(func(t *testing.T, body []byte, off uint32) {
		dir := t.TempDir()
		fx := gitfixture.Init(t, dir)
		h := strings.Repeat("ab", 20)
		var idx bytes.Buffer
		idx.WriteString("\xfftOc\x00\x00\x00\x02")
		for i := range 256 {
			n := uint32(0)
			if i >= 0xab {
				n = 1
			}
			_ = binary.Write(&idx, binary.BigEndian, n)
		}
		idx.WriteString(strings.Repeat("\xab", 20) + "\x00\x00\x00\x00")
		_ = binary.Write(&idx, binary.BigEndian, off)
		idx.WriteString(strings.Repeat("\x00", 40))
		fx.Write("objects/pack/pack-x.idx", idx.String())
		fx.Write("objects/pack/pack-x.pack", "PACK\x00\x00\x00\x02\x00\x00\x00\x01"+string(body)+strings.Repeat("\x00", 20))
		fx.Write("refs/heads/main", h)
		r, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err := headCommit(r); err == nil {
			t.Error("a damaged object was accepted")
		}
	})
}
