// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Exclusion leaves a file or a directory out of a scan. The files are not
// parsed, and to the parsers of other files they do not exist.
type Exclusion struct {
	// Path is the slash-separated path relative to the scan root, without a
	// slash at the end. It is compared exactly, on every system: the same
	// configuration must exclude the same files everywhere.
	Path string
	// Dir says that the path is a directory; everything below it is
	// excluded. An entry only applies to what it says it is.
	Dir bool
	// Reason says why, for reports.
	Reason string
	// Expires is when the exclusion stops applying.
	Expires time.Time
}

// ExclusionStatus is the outcome of an [Exclusion].
type ExclusionStatus string

// Exclusion statuses.
const (
	// ExclusionApplied: the entry left something out of the scan.
	ExclusionApplied ExclusionStatus = "applied"
	// ExclusionExpired: the entry expired, so the path was scanned.
	ExclusionExpired ExclusionStatus = "expired"
	// ExclusionNotFound: the walk found nothing with this path.
	ExclusionNotFound ExclusionStatus = "not_found"
	// ExclusionWrongType: the entry names a file but the path is a
	// directory, or the other way around. The path was scanned.
	ExclusionWrongType ExclusionStatus = "wrong_type"
	// ExclusionNoEffect: the path exists, but the scan would not have read
	// anything there.
	ExclusionNoEffect ExclusionStatus = "no_effect"
)

// ExcludedFile is a manifest or lockfile that was not read.
type ExcludedFile struct {
	Path      string
	Ecosystem domain.Ecosystem
}

// ExclusionOutcome says what an [Exclusion] left out.
type ExclusionOutcome struct {
	Exclusion
	Status ExclusionStatus
	// Files are the manifests and lockfiles that were not read, ordered by
	// path. Only names are looked at. An excluded file with another name is
	// listed when a parser asked for it.
	Files []ExcludedFile
	// Incomplete is true when Files may lack some, because a part of the
	// directory could not be listed or a walk limit was hit.
	Incomplete bool
	// texts is set when files were left out that only their content could
	// have made dependency files. They are not listed in Files.
	texts bool
	// UsedBy are scanned files whose parser asked for an excluded path, so
	// their result can be less precise.
	UsedBy []string
	// Similar is a path on disk that differs only in letter case or Unicode
	// normalization, when nothing has the exact path.
	Similar string
}

// ErrExcluded is the error for a path that is excluded from the scan. It
// is an [fs.ErrNotExist], so that parsers treat the path as missing.
var ErrExcluded error = excludedError{}

type excludedError struct{}

func (excludedError) Error() string        { return "excluded from the scan by scope.exclude" }
func (excludedError) Is(target error) bool { return target == fs.ErrNotExist }

// foldPath maps paths that a file system may treat as the same name to one
// string.
func foldPath(p string) string {
	return norm.NFC.String(strings.ToLower(strings.ToUpper(norm.NFD.String(p))))
}

// exclusions holds the entries of a scan. During the walk it matches paths;
// afterwards it is only read, except for the uses.
type exclusions struct {
	out []ExclusionOutcome
	// pending has the entries that have not expired, by path and by folded
	// path; matched those that the walk applied.
	pending       map[string]int
	pendingFolded map[string][]int
	matched       map[string]int
	matchedFolded map[string][]int
	// listed counts the entries visited below excluded directories. They
	// have their own limit: excluding a huge directory must be possible.
	listed int
}

func newExclusions(list []Exclusion, now time.Time) *exclusions {
	x := &exclusions{
		out: make([]ExclusionOutcome, len(list)), pending: map[string]int{}, pendingFolded: map[string][]int{},
		matched: map[string]int{}, matchedFolded: map[string][]int{},
	}
	for i, e := range list {
		x.out[i] = ExclusionOutcome{Exclusion: e, Status: ExclusionNotFound}
		if !now.Before(e.Expires) {
			x.out[i].Status = ExclusionExpired
			continue
		}
		x.pending[e.Path] = i
		f := foldPath(e.Path)
		x.pendingFolded[f] = append(x.pendingFolded[f], i)
	}
	return x
}

// match returns the entry that excludes the path p found by the walk, or
// nil.
func (x *exclusions) match(p string, dir bool) *ExclusionOutcome {
	if len(x.pending) == 0 {
		return nil
	}
	for _, j := range x.pendingFolded[foldPath(p)] {
		if e := &x.out[j]; e.Path != p && e.Similar == "" {
			e.Similar = p
		}
	}
	i, ok := x.pending[p]
	if !ok {
		return nil
	}
	e := &x.out[i]
	if e.Dir != dir {
		e.Status = ExclusionWrongType
		return nil
	}
	e.Status = ExclusionNoEffect
	x.matched[p] = i
	f := foldPath(p)
	x.matchedFolded[f] = append(x.matchedFolded[f], i)
	return e
}

// add records a manifest or lockfile that is not read.
func (e *ExclusionOutcome) add(adapters []domain.EcosystemAdapter, p string) {
	adapter, _ := matchAdapter(adapters, p)
	format, known := Classify(p)
	if adapter == nil && (!known || format.Uncertain) {
		return
	}
	if format.AnyText && e.Dir {
		e.texts = true
		return
	}
	eco := format.Ecosystem
	if adapter != nil {
		eco = adapter.Ecosystem()
	}
	e.Files = append(e.Files, ExcludedFile{Path: p, Ecosystem: eco})
}

// list records the manifests and lockfiles below an excluded directory. It
// opens no files. What it cannot list makes the outcome incomplete, not the
// scan: the user chose not to scan the directory.
func (x *exclusions) list(ctx context.Context, fsys fs.FS, e *ExclusionOutcome, adapters []domain.EcosystemAdapter,
	ignore map[string]bool, opts Options) error {
	return fs.WalkDir(fsys, e.Path, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			e.Incomplete = true
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p == e.Path {
			return nil
		}
		if x.listed >= opts.MaxEntries {
			e.Incomplete = true
			return fs.SkipAll
		}
		x.listed++
		mode := d.Type()
		switch {
		case d.IsDir() && ignore[d.Name()]:
			return fs.SkipDir
		case d.IsDir() && strings.Count(p, "/")+1 > opts.MaxDepth:
			e.Incomplete = true
			return fs.SkipDir
		case mode.IsRegular() || mode&fs.ModeSymlink != 0:
			e.add(adapters, p)
		}
		return nil
	})
}

// finish sorts the outcomes and settles their status. uses lists per
// scanned file the entries that its parser asked for.
func (x *exclusions) finish(paths []string, uses [][]int) []ExclusionOutcome {
	for i, p := range paths {
		for _, j := range uses[i] {
			x.out[j].UsedBy = append(x.out[j].UsedBy, p)
		}
	}
	for i := range x.out {
		e := &x.out[i]
		if !e.Dir && len(e.Files) == 0 && len(e.UsedBy) > 0 {
			// Not a well-known name, but a parser would have read it.
			e.Files = []ExcludedFile{{Path: e.Path}}
		}
		slices.SortFunc(e.Files, func(a, b ExcludedFile) int { return strings.Compare(a.Path, b.Path) })
		if e.texts && len(e.Files) == 0 {
			// Nobody looked at them, so there may be some.
			e.Incomplete = true
		}
		if e.Status == ExclusionNoEffect && (len(e.Files) > 0 || e.Incomplete || len(e.UsedBy) > 0) {
			e.Status = ExclusionApplied
		}
		if e.Status != ExclusionNotFound {
			e.Similar = ""
		}
	}
	return x.out
}

// ExclusionsApplied reports whether an exclusion left something out, so
// that the scan does not cover the whole directory.
func (r *Result) ExclusionsApplied() bool {
	return slices.ContainsFunc(r.Exclusions, func(e ExclusionOutcome) bool { return e.Status == ExclusionApplied })
}

// Excluded reports whether the path p, relative to the scan root, was
// excluded.
func (r *Result) Excluded(p string) bool {
	return slices.ContainsFunc(r.Exclusions, func(e ExclusionOutcome) bool {
		if e.Status != ExclusionApplied && e.Status != ExclusionNoEffect {
			return false
		}
		return p == e.Path || e.Dir && strings.HasPrefix(p, e.Path+"/")
	})
}

// excludeFS hides excluded paths from a parser and remembers which entries
// it asked for.
type excludeFS struct {
	fs.StatFS
	x *exclusions

	mu   sync.Mutex
	used map[int]bool
}

var _ fs.ReadDirFS = (*excludeFS)(nil)

func newExcludeFS(base fs.StatFS, x *exclusions) *excludeFS {
	return &excludeFS{StatFS: base, x: x, used: map[int]bool{}}
}

// entry returns the entry that excludes name. On a file system that ignores
// letter case or Unicode normalization, another spelling of an excluded
// path is the same file and is excluded too.
func (f *excludeFS) entry(name string) (int, bool) {
	if !fs.ValidPath(name) {
		return 0, false // refused by the file system below
	}
	for end := 0; end < len(name); end++ {
		n := strings.IndexByte(name[end:], '/')
		if n < 0 {
			end = len(name)
		} else {
			end += n
		}
		prefix := name[:end]
		if i, ok := f.x.matched[prefix]; ok {
			return i, true
		}
		for _, i := range f.x.matchedFolded[foldPath(prefix)] {
			a, errA := f.StatFS.Stat(prefix)
			b, errB := f.StatFS.Stat(f.x.out[i].Path)
			if errA == nil && errB == nil && os.SameFile(a, b) {
				return i, true
			}
		}
	}
	return 0, false
}

// check fails for an excluded path. Asking for a path that does not exist
// anyway is not a use.
func (f *excludeFS) check(op, name string) error {
	i, ok := f.entry(name)
	if !ok {
		return nil
	}
	if _, err := f.StatFS.Stat(name); errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f.use(i)
	return &fs.PathError{Op: op, Path: name, Err: ErrExcluded}
}

func (f *excludeFS) use(i int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.used[i] = true
}

// uses returns the entries that were asked for, in configuration order.
func (f *excludeFS) uses() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]int, 0, len(f.used))
	for i := range f.used {
		out = append(out, i)
	}
	slices.Sort(out)
	return out
}

// note explains a parse error that an exclusion may have caused.
func (f *excludeFS) note() string {
	var paths []string
	for _, i := range f.uses() {
		paths = append(paths, f.x.out[i].Path)
	}
	if len(paths) == 0 {
		return ""
	}
	return fmt.Sprintf(" (scope.exclude hides %s from this file)", strings.Join(paths, ", "))
}

// Stat implements [fs.StatFS].
func (f *excludeFS) Stat(name string) (fs.FileInfo, error) {
	if err := f.check("stat", name); err != nil {
		return nil, err
	}
	return f.StatFS.Stat(name)
}

// Open implements [fs.FS].
func (f *excludeFS) Open(name string) (fs.File, error) {
	if err := f.check("open", name); err != nil {
		return nil, err
	}
	file, err := f.StatFS.Open(name)
	if err != nil {
		return nil, err
	}
	if _, ok := file.(fs.ReadDirFile); ok {
		// Listing goes through ReadDir, which leaves out excluded entries.
		return struct{ fs.File }{file}, nil
	}
	return file, nil
}

// ReadDir implements [fs.ReadDirFS].
func (f *excludeFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if err := f.check("readdir", name); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(f.StatFS, name)
	return slices.DeleteFunc(entries, func(d fs.DirEntry) bool {
		i, ok := f.x.matched[path.Join(name, d.Name())]
		if ok {
			f.use(i)
		}
		return ok
	}), err
}

// HideFS returns fsys without the paths for which excluded returns true,
// so that an older revision of a file is parsed like the current one.
func HideFS(fsys fs.StatFS, excluded func(name string) bool) fs.FS {
	return hideFS{fsys, excluded}
}

type hideFS struct {
	fs.StatFS
	excluded func(string) bool
}

var _ fs.ReadDirFS = hideFS{}

func (h hideFS) check(op, name string) error {
	if h.excluded(name) {
		return &fs.PathError{Op: op, Path: name, Err: ErrExcluded}
	}
	return nil
}

func (h hideFS) Stat(name string) (fs.FileInfo, error) {
	if err := h.check("stat", name); err != nil {
		return nil, err
	}
	return h.StatFS.Stat(name)
}

func (h hideFS) Open(name string) (fs.File, error) {
	if err := h.check("open", name); err != nil {
		return nil, err
	}
	return h.StatFS.Open(name)
}

func (h hideFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if err := h.check("readdir", name); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(h.StatFS, name)
	return slices.DeleteFunc(entries, func(d fs.DirEntry) bool { return h.excluded(path.Join(name, d.Name())) }), err
}
