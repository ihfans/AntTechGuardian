// SPDX-License-Identifier: AGPL-3.0-or-later

// Package gitfixture writes small git repositories with chosen commit dates
// and parents for tests. It writes loose objects itself, so tests need no
// git executable and the commit hashes are the same everywhere.
package gitfixture

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1" // #nosec G505 -- git object names are SHA-1
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// Repo is a repository under construction.
type Repo struct {
	t   temprepo.TB
	Dir string
}

// Init creates an empty repository with branch main in dir.
func Init(t temprepo.TB, dir string) *Repo {
	t.Helper()
	r := &Repo{t: t, Dir: dir}
	for _, d := range []string{"objects", "refs/heads"} {
		if err := os.MkdirAll(filepath.Join(dir, ".git", filepath.FromSlash(d)), 0o750); err != nil {
			t.Fatalf("%v", err)
		}
	}
	r.Write("HEAD", "ref: refs/heads/main\n")
	r.Write("config", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n")
	return r
}

// Write writes a file below .git.
func (r *Repo) Write(name, content string) {
	r.t.Helper()
	p := filepath.Join(r.Dir, ".git", filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		r.t.Fatalf("%v", err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		r.t.Fatalf("%v", err)
	}
}

// Object stores a loose object and returns its name.
func (r *Repo) Object(typ string, data []byte) string {
	r.t.Helper()
	full := append(fmt.Appendf(nil, "%s %d\x00", typ, len(data)), data...)
	sum := sha1.Sum(full) // #nosec G401 -- see the import
	name := hex.EncodeToString(sum[:])
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	_, _ = w.Write(full)
	_ = w.Close()
	r.Write("objects/"+name[:2]+"/"+name[2:], b.String())
	return name
}

// ObjectPath returns the path of a loose object on disk.
func (r *Repo) ObjectPath(name string) string {
	return filepath.Join(r.Dir, ".git", "objects", name[:2], name[2:])
}

// Tree stores the files, keyed by slash-separated path, and returns the
// name of their tree.
func (r *Repo) Tree(files map[string]string) string {
	r.t.Helper()
	type entry struct{ mode, name, hash string }
	var entries []entry
	dirs := map[string]map[string]string{}
	for p, content := range files {
		if dir, rest, ok := strings.Cut(p, "/"); ok {
			if dirs[dir] == nil {
				dirs[dir] = map[string]string{}
			}
			dirs[dir][rest] = content
			continue
		}
		entries = append(entries, entry{"100644", p, r.Object("blob", []byte(content))})
	}
	for d, sub := range dirs {
		entries = append(entries, entry{"40000", d, r.Tree(sub)})
	}
	key := func(e entry) string {
		if e.mode == "40000" {
			return e.name + "/"
		}
		return e.name
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(key(a), key(b)) })
	var b bytes.Buffer
	for _, e := range entries {
		h, _ := hex.DecodeString(e.hash)
		fmt.Fprintf(&b, "%s %s\x00%s", e.mode, e.name, h)
	}
	return r.Object("tree", b.Bytes())
}

// Commit stores a commit of the files, makes it the tip of main and returns
// its name.
func (r *Repo) Commit(when time.Time, files map[string]string, parents ...string) string {
	r.t.Helper()
	return r.CommitTree(when, r.Tree(files), parents...)
}

// CommitTree is Commit for a tree that is already stored, or missing.
func (r *Repo) CommitTree(when time.Time, tree string, parents ...string) string {
	r.t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "tree %s\n", tree)
	for _, p := range parents {
		fmt.Fprintf(&b, "parent %s\n", p)
	}
	who := fmt.Sprintf("antguard test <test@antguard.invalid> %d +0700", when.Unix())
	fmt.Fprintf(&b, "author %s\ncommitter %s\n\nchange\n", who, who)
	h := r.Object("commit", []byte(b.String()))
	r.Write("refs/heads/main", h+"\n")
	return h
}
