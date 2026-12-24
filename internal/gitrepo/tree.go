// SPDX-License-Identifier: AGPL-3.0-or-later

package gitrepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"strings"
	"sync"
	"time"
)

type treeEntry struct {
	name string
	mode string
	hash Hash
}

func (e treeEntry) isDir() bool     { return e.mode == "40000" }
func (e treeEntry) isRegular() bool { return strings.HasPrefix(e.mode, "100") }

func parseTree(data []byte) ([]treeEntry, error) {
	var out []treeEntry
	for len(data) > 0 {
		head, rest, ok := bytes.Cut(data, []byte{0})
		mode, name, sp := strings.Cut(string(head), " ")
		if !ok || !sp || name == "" || len(rest) < hashLen {
			return nil, fmt.Errorf("%w: tree entry", ErrCorrupt)
		}
		e := treeEntry{name: name, mode: mode}
		copy(e.hash[:], rest)
		out = append(out, e)
		data = rest[hashLen:]
	}
	return out, nil
}

// TreeFS is the read-only file system of one commit. It remembers what was
// read, so that a caller can tell whether another commit would give the same
// answers; see [TreeFS.Reads]. Symbolic links and submodules cannot be
// opened. It is safe for concurrent use.
type TreeFS struct {
	repo *Repo
	ctx  context.Context
	tree Hash

	mu    sync.Mutex
	trees map[Hash][]treeEntry
	reads map[string]string
}

var (
	_ fs.StatFS    = (*TreeFS)(nil)
	_ fs.ReadDirFS = (*TreeFS)(nil)
)

// TreeFS returns the files of a tree. Reads fail once ctx is done.
func (r *Repo) TreeFS(ctx context.Context, tree Hash) *TreeFS {
	return &TreeFS{repo: r, ctx: ctx, tree: tree, trees: map[Hash][]treeEntry{}, reads: map[string]string{}}
}

func (t *TreeFS) entries(h Hash) ([]treeEntry, error) {
	if es, ok := t.trees[h]; ok {
		return es, nil
	}
	data, err := t.repo.read(t.ctx, h, typeTree)
	if err != nil {
		return nil, err
	}
	es, err := parseTree(data)
	if err != nil {
		return nil, err
	}
	t.trees[h] = es
	return es, nil
}

// lookup finds a path without recording it.
func (t *TreeFS) lookup(name string) (treeEntry, error) {
	if !fs.ValidPath(name) {
		return treeEntry{}, fs.ErrInvalid
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	cur := treeEntry{name: ".", mode: "40000", hash: t.tree}
	if name == "." {
		return cur, nil
	}
	for elem := range strings.SplitSeq(name, "/") {
		if !cur.isDir() {
			return treeEntry{}, fs.ErrNotExist
		}
		es, err := t.entries(cur.hash)
		if err != nil {
			return treeEntry{}, err
		}
		found := false
		for _, e := range es {
			if e.name == elem {
				cur, found = e, true
				break
			}
		}
		if !found {
			return treeEntry{}, fs.ErrNotExist
		}
	}
	return cur, nil
}

// Signature identifies the content at a path: two trees with the same
// signature have the same file or directory there. It is empty when the path
// does not exist.
func (t *TreeFS) Signature(name string) (string, error) {
	e, err := t.lookup(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return e.mode + " " + e.hash.String(), nil
}

// Reads returns the paths that were asked for, with their signatures.
func (t *TreeFS) Reads() map[string]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return maps.Clone(t.reads)
}

func (t *TreeFS) find(op, name string) (treeEntry, error) {
	e, err := t.lookup(name)
	sig := ""
	if err == nil {
		sig = e.mode + " " + e.hash.String()
	}
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		t.mu.Lock()
		t.reads[name] = sig
		t.mu.Unlock()
	}
	if err == nil && !e.isDir() && !e.isRegular() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		return e, &fs.PathError{Op: op, Path: name, Err: err}
	}
	return e, nil
}

// Open implements [fs.FS].
func (t *TreeFS) Open(name string) (fs.File, error) {
	e, err := t.find("open", name)
	if err != nil {
		return nil, err
	}
	if e.isDir() {
		return &treeFile{info: fileInfo{e, 0}, Reader: bytes.NewReader(nil)}, nil
	}
	data, err := t.repo.read(t.ctx, e.hash, typeBlob)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return &treeFile{info: fileInfo{e, int64(len(data))}, Reader: bytes.NewReader(data)}, nil
}

// Stat implements [fs.StatFS].
func (t *TreeFS) Stat(name string) (fs.FileInfo, error) {
	f, err := t.Open(name)
	if err != nil {
		return nil, err
	}
	return f.Stat()
}

// ReadDir implements [fs.ReadDirFS].
func (t *TreeFS) ReadDir(name string) ([]fs.DirEntry, error) {
	e, err := t.find("readdir", name)
	if err != nil {
		return nil, err
	}
	if !e.isDir() {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errors.New("not a directory")}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	es, err := t.entries(e.hash)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	out := make([]fs.DirEntry, len(es))
	for i, c := range es {
		out[i] = fs.FileInfoToDirEntry(fileInfo{c, 0})
	}
	return out, nil
}

type fileInfo struct {
	entry treeEntry
	size  int64
}

func (i fileInfo) Name() string       { return path.Base(i.entry.name) }
func (i fileInfo) Size() int64        { return i.size }
func (i fileInfo) ModTime() time.Time { return time.Time{} }
func (i fileInfo) IsDir() bool        { return i.entry.isDir() }
func (i fileInfo) Sys() any           { return nil }
func (i fileInfo) Mode() fs.FileMode {
	switch {
	case i.entry.isDir():
		return fs.ModeDir | 0o555
	case i.entry.isRegular():
		return 0o444
	}
	return fs.ModeIrregular
}

type treeFile struct {
	info fileInfo
	*bytes.Reader
}

func (f *treeFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *treeFile) Close() error               { return nil }
func (f *treeFile) Read(p []byte) (int, error) {
	if f.info.IsDir() {
		return 0, &fs.PathError{Op: "read", Path: f.info.Name(), Err: errors.New("is a directory")}
	}
	return f.Reader.Read(p)
}
