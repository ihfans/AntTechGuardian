// SPDX-License-Identifier: AGPL-3.0-or-later

// Package gitrepo reads commits, trees and files from the .git directory
// of an untrusted repository.
//
// # Safety
//
// It never starts a process and never reads hooks, attributes or
// replacement refs, so nothing in the repository can choose a program to run
// or a server to contact. All reads are confined to one git directory with
// [os.Root] and refuse symbolic links and special files. Object alternates
// name directories elsewhere and are not followed. A .git file (linked
// worktree, submodule) is followed only when the directory it names points
// back to it, see link.go; core.worktree is the only setting that is ever
// read from a configuration, and only for that. Object sizes, delta chains,
// the number of packs and the total amount of inflated data are bounded, and
// every object is compared with its hash.
//
// # Scope
//
// Supported are SHA-1 repositories with loose objects and version 2 pack
// indexes. Everything else is an error, never a guess.
package gitrepo

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1" // #nosec G505 -- git object names are SHA-1; not used as a security control
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Errors that say why history cannot be read. Match them with [errors.Is].
var (
	// ErrNotRepository: the directory has no .git entry.
	ErrNotRepository = errors.New("not a git repository")
	// ErrGitFile: .git is a file that names another directory, as in a
	// linked worktree or a submodule, and that directory does not confirm
	// that it belongs to this one.
	ErrGitFile = errors.New(".git is a file whose target does not point back to it")
	// ErrUnsupported: the repository uses a format this package does not
	// read.
	ErrUnsupported = errors.New("unsupported repository format")
	// ErrNoCommits: the current branch has no commit.
	ErrNoCommits = errors.New("the current branch has no commits")
	// ErrMissing: an object is not in the repository, as in a partial clone
	// or one that borrows objects from another repository.
	ErrMissing = errors.New("object is missing")
	// ErrCorrupt: the data is malformed.
	ErrCorrupt = errors.New("corrupt repository data")
	// ErrLimit: a size limit was reached.
	ErrLimit = errors.New("limit reached")
)

const (
	maxRefFile    = 32 << 20
	maxShallow    = 8 << 20
	maxPacks      = 200
	maxDeltaChain = 4096
	maxCache      = 64 << 20
	maxCacheEntry = 4 << 20
	// DefaultMaxObject is the largest object that is read.
	DefaultMaxObject = 64 << 20
	// DefaultMaxTotal bounds the inflated data of one Repo.
	DefaultMaxTotal = 4 << 30
)

// Hash is a SHA-1 object name.
type Hash [sha1.Size]byte

// String returns the hexadecimal form.
func (h Hash) String() string { return hex.EncodeToString(h[:]) }

func parseHash(s string) (Hash, error) {
	var h Hash
	if len(s) == 64 {
		if _, err := hex.DecodeString(s); err == nil {
			return h, fmt.Errorf("%w: SHA-256 object names", ErrUnsupported)
		}
	}
	if len(s) != 2*len(h) {
		return h, fmt.Errorf("%w: invalid object name", ErrCorrupt)
	}
	if _, err := hex.Decode(h[:], []byte(s)); err != nil {
		return h, fmt.Errorf("%w: invalid object name", ErrCorrupt)
	}
	return h, nil
}

type objType int

const (
	typeCommit objType = 1
	typeTree   objType = 2
	typeBlob   objType = 3
	typeTag    objType = 4
	typeOfs    objType = 6
	typeRef    objType = 7
)

var typeNames = map[objType]string{typeCommit: "commit", typeTree: "tree", typeBlob: "blob", typeTag: "tag"}

type object struct {
	typ  objType
	data []byte
}

type cacheKey struct {
	pack   *pack
	offset int64
}

// Repo is an open repository. It is safe for concurrent use.
type Repo struct {
	mu   sync.Mutex
	root *os.Root
	// linked is the directory of a linked worktree below root, such as
	// "worktrees/name"; empty for the main work tree.
	linked    string
	closed    bool
	maxObject int64
	budget    int64
	packs     []*pack
	packsErr  error
	listed    bool
	shallow   map[Hash]bool
	cache     map[cacheKey]object
	cacheSize int64
}

func newRepo(root *os.Root) *Repo {
	return &Repo{root: root, maxObject: DefaultMaxObject, budget: DefaultMaxTotal, cache: map[cacheKey]object{}, shallow: map[Hash]bool{}}
}

// Open opens the repository whose work tree is dir. It looks only at
// dir/.git and does not search the parent directories.
func Open(dir string) (*Repo, error) {
	name := filepath.Join(dir, ".git")
	fi, err := os.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ErrNotRepository
	case err != nil:
		return nil, err
	case fi.Mode().IsRegular():
		return openLink(dir)
	case !fi.IsDir():
		return nil, fmt.Errorf("%w: .git is not a directory", ErrUnsupported)
	}
	root, err := os.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	r := newRepo(root)
	if got, err := root.Stat("."); err != nil || !os.SameFile(fi, got) {
		err = errors.New(".git changed while it was opened")
		_ = root.Close()
		return nil, err
	}
	if err := r.init(); err != nil {
		_ = root.Close()
		return nil, err
	}
	return r, nil
}

func (r *Repo) init() error {
	for _, name := range []string{"commondir", "reftable"} {
		if _, err := r.root.Lstat(name); err == nil {
			return fmt.Errorf("%w: %s", ErrUnsupported, name)
		}
	}
	data, err := r.readFile("shallow", maxShallow)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for line := range strings.FieldsSeq(string(data)) {
		h, err := parseHash(line)
		if err != nil {
			return err
		}
		r.shallow[h] = true
	}
	return nil
}

// Close releases the files. Later reads fail.
func (r *Repo) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	for _, p := range r.packs {
		p.close()
	}
	return r.root.Close()
}

// IsShallow reports whether the parents of a commit were left out by a
// shallow clone.
func (r *Repo) IsShallow(h Hash) bool { return r.shallow[h] }

// open opens a regular file below .git without following symbolic links.
func (r *Repo) open(name string) (*os.File, int64, error) {
	if !fs.ValidPath(name) || !filepath.IsLocal(filepath.FromSlash(name)) {
		return nil, 0, fmt.Errorf("%w: invalid file name", ErrCorrupt)
	}
	var info fs.FileInfo
	prefix := ""
	for elem := range strings.SplitSeq(name, "/") {
		prefix = path.Join(prefix, elem)
		fi, err := r.root.Lstat(filepath.FromSlash(prefix))
		if err != nil {
			return nil, 0, err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, 0, fmt.Errorf("%w: symbolic link in .git", ErrUnsupported)
		}
		info = fi
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%w: not a regular file", ErrCorrupt)
	}
	f, err := r.root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, 0, err
	}
	got, err := f.Stat()
	if err != nil || !os.SameFile(info, got) {
		_ = f.Close()
		return nil, 0, errors.New("file changed while it was opened")
	}
	return f, got.Size(), nil
}

func (r *Repo) readFile(name string, limit int64) ([]byte, error) {
	f, _, err := r.open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, limit)
}

func readLimited(rd io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(rd, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrLimit
	}
	return data, nil
}

// Head returns the commit that is checked out.
func (r *Repo) Head() (Hash, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	name := "HEAD"
	for range 6 {
		file := name
		if r.linked != "" {
			switch {
			case name == "HEAD":
				file = r.linked + "/HEAD"
			case strings.HasPrefix(name, "refs/worktree/"), strings.HasPrefix(name, "refs/bisect/"), strings.HasPrefix(name, "refs/rewritten/"):
				return Hash{}, fmt.Errorf("%w: reference of a single worktree", ErrUnsupported)
			}
		}
		data, err := r.readFile(file, 4096)
		if errors.Is(err, fs.ErrNotExist) && name != "HEAD" {
			return r.packedRef(name)
		}
		if err != nil {
			return Hash{}, err
		}
		s := strings.TrimSpace(string(data))
		ref, ok := strings.CutPrefix(s, "ref:")
		if !ok {
			return parseHash(s)
		}
		if name = strings.TrimSpace(ref); !strings.HasPrefix(name, "refs/") {
			return Hash{}, fmt.Errorf("%w: invalid reference", ErrCorrupt)
		}
	}
	return Hash{}, fmt.Errorf("%w: too many symbolic references", ErrCorrupt)
}

func (r *Repo) packedRef(name string) (Hash, error) {
	f, size, err := r.open("packed-refs")
	if errors.Is(err, fs.ErrNotExist) {
		return Hash{}, ErrNoCommits
	}
	if err != nil {
		return Hash{}, err
	}
	defer f.Close()
	if size > maxRefFile {
		return Hash{}, ErrLimit
	}
	sc := bufio.NewScanner(io.LimitReader(f, maxRefFile))
	for sc.Scan() {
		if h, ref, ok := strings.Cut(sc.Text(), " "); ok && ref == name {
			return parseHash(h)
		}
	}
	if err := sc.Err(); err != nil {
		return Hash{}, err
	}
	return Hash{}, ErrNoCommits
}

// read returns an object and checks its type and hash.
func (r *Repo) read(ctx context.Context, h Hash, want objType) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, fs.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	obj, err := r.loose(h)
	if errors.Is(err, fs.ErrNotExist) {
		obj, err = r.packed(ctx, h)
	}
	if err != nil {
		return nil, fmt.Errorf("object %s: %w", h, err)
	}
	if obj.typ != want {
		return nil, fmt.Errorf("object %s: %w: is a %s, not a %s", h, ErrCorrupt, typeNames[obj.typ], typeNames[want])
	}
	sum := sha1.New() // #nosec G401 -- see the import
	fmt.Fprintf(sum, "%s %d\x00", typeNames[obj.typ], len(obj.data))
	sum.Write(obj.data)
	if !bytes.Equal(sum.Sum(nil), h[:]) {
		return nil, fmt.Errorf("object %s: %w: hash mismatch", h, ErrCorrupt)
	}
	return obj.data, nil
}

// spend accounts for n inflated bytes.
func (r *Repo) spend(n int64) error {
	if n < 0 || n > r.maxObject || n > r.budget {
		return ErrLimit
	}
	r.budget -= n
	return nil
}

func (r *Repo) loose(h Hash) (object, error) {
	s := h.String()
	f, _, err := r.open("objects/" + s[:2] + "/" + s[2:])
	if err != nil {
		return object{}, err
	}
	defer f.Close()
	zr, err := zlib.NewReader(f)
	if err != nil {
		return object{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	defer zr.Close()
	br := bufio.NewReader(zr)
	var head []byte
	for len(head) < 32 {
		c, err := br.ReadByte()
		if err != nil {
			return object{}, fmt.Errorf("%w: object header", ErrCorrupt)
		}
		if c == 0 {
			break
		}
		head = append(head, c)
	}
	name, length, _ := strings.Cut(string(head), " ")
	size, err := strconv.ParseInt(length, 10, 64)
	if err != nil || size < 0 {
		return object{}, fmt.Errorf("%w: object header", ErrCorrupt)
	}
	if err := r.spend(size); err != nil {
		return object{}, err
	}
	data, err := readExactly(br, size)
	if err != nil {
		return object{}, err
	}
	for t, n := range typeNames {
		if n == name {
			return object{t, data}, nil
		}
	}
	return object{}, fmt.Errorf("%w: unknown object type", ErrCorrupt)
}

// readExactly reads size bytes and makes sure that nothing follows. Memory
// grows with the data that is really there, not with the claimed size.
func readExactly(rd io.Reader, size int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(rd, size+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	if int64(len(data)) != size {
		return nil, fmt.Errorf("%w: object size", ErrCorrupt)
	}
	return data, nil
}

// Commit is the part of a commit that says what it contains and when it was
// made. Names, addresses and the message are not read.
type Commit struct {
	Hash    Hash
	Tree    Hash
	Parents []Hash
	// Authored and Committed are the times recorded in the commit. Anyone
	// who creates a commit can choose them.
	Authored, Committed time.Time
}

// Commit reads a commit.
func (r *Repo) Commit(ctx context.Context, h Hash) (*Commit, error) {
	data, err := r.read(ctx, h, typeCommit)
	if err != nil {
		return nil, err
	}
	c, err := parseCommit(data)
	if err != nil {
		return nil, fmt.Errorf("commit %s: %w", h, err)
	}
	c.Hash = h
	return c, nil
}

func parseCommit(data []byte) (*Commit, error) {
	head, _, _ := bytes.Cut(data, []byte("\n\n"))
	c := &Commit{}
	var tree, author, committer bool
	for line := range strings.SplitSeq(string(head), "\n") {
		key, value, _ := strings.Cut(line, " ")
		var err error
		switch key {
		case "tree":
			if tree {
				return nil, fmt.Errorf("%w: second tree", ErrCorrupt)
			}
			tree = true
			c.Tree, err = parseHash(value)
		case "parent":
			var p Hash
			p, err = parseHash(value)
			c.Parents = append(c.Parents, p)
		case "author":
			if !author {
				c.Authored, err = parseTime(value)
			}
			author = true
		case "committer":
			if !committer {
				c.Committed, err = parseTime(value)
			}
			committer = true
		}
		if err != nil {
			return nil, err
		}
	}
	if !tree || !committer {
		return nil, fmt.Errorf("%w: incomplete commit", ErrCorrupt)
	}
	return c, nil
}

// parseTime reads the time at the end of "name <address> seconds zone".
func parseTime(s string) (time.Time, error) {
	f := strings.Fields(s[strings.LastIndexByte(s, '>')+1:])
	if len(f) == 0 {
		return time.Time{}, fmt.Errorf("%w: commit time", ErrCorrupt)
	}
	sec, err := strconv.ParseInt(f[0], 10, 64)
	// The upper bound is the year 9999, the last one JSON can represent.
	if err != nil || sec < 0 || sec > 253402300799 {
		return time.Time{}, fmt.Errorf("%w: commit time", ErrCorrupt)
	}
	return time.Unix(sec, 0).UTC(), nil
}
