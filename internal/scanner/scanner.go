// SPDX-License-Identifier: AGPL-3.0-or-later

// Package scanner discovers the manifests and lockfiles of a project
// directory, hands them to the ecosystem adapters and assembles the
// dependency graph and the coverage report of the scan.
//
// # Safety
//
// The scanned directory is treated as untrusted. The walk and every file
// read go through an [os.Root] opened on the target, so neither "../"
// paths nor symbolic links can reach files outside it. Symbolic links are
// never followed, not even when they point inside the target: they are
// listed in [Result.Skipped] with [SkipSymlink]. A link that points inside
// the target is redundant (its destination is walked anyway) and one that
// points outside is out of scope. A symbolic link whose name is a manifest
// or lockfile is also recorded in the coverage as [domain.FileUnsupported],
// so a lockfile that is a link is never skipped silently. Special files such as named pipes and
// devices are never opened. Files larger than [Options.MaxFileSize] are
// not parsed, the walk stops at [Options.MaxDepth] and
// [Options.MaxEntries], and every parse runs with a timeout. Hitting one of
// these limits on a candidate file or directory makes the scan incomplete.
//
// # Discovery
//
// Every regular file is offered to the registered adapters (see
// [Registry]); the first adapter whose Handles accepts the path parses it.
// A file that no adapter handles but that [Classify] recognizes as a
// manifest or lockfile is reported as [domain.FileUnsupported], so gaps are
// never silent. Version control metadata and installed dependency trees
// are not walked (see [DefaultIgnoreDirs]): lockfiles, not installed
// copies, are the source of truth.
//
// A file can also name others as dependency files, such as a Dockerfile that
// runs "pip install -r deps/base.lst"; see [domain.ParseResult.Includes].
// Those are read after the rest, whatever they are called.
//
// # Exclusions
//
// A path in [Options.Exclusions] is not parsed, and the parsers of other
// files see it as missing. What was left out is part of the result; see
// [ExclusionOutcome].
//
// # Fail-closed coverage
//
// Unsupported files, files that failed to parse, and walk limits that were
// hit are exit reasons (exit code 3) unless the user accepted a partial
// result with [Options.AllowPartial], which is recorded in the result.
//
// # Concurrency
//
// Files are parsed by a bounded worker pool. Coverage is sorted by path,
// so the output does not depend on scheduling. A panic in an adapter is
// recovered and reported as a parse error of that file.
package scanner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

// Default limits.
const (
	DefaultMaxFileSize  int64 = 64 << 20 // 64 MiB per manifest or lockfile
	DefaultMaxEntries         = 1_000_000
	DefaultMaxDepth           = 64
	DefaultParseTimeout       = 2 * time.Minute
	// maxDetail bounds the length of a diagnostic stored in the coverage.
	maxDetail = 512
)

// DefaultIgnoreDirs are directory names that are not walked: version
// control metadata and trees of installed packages, whose contents are
// described by the project's lockfiles.
var DefaultIgnoreDirs = []string{".git", ".hg", ".svn", "node_modules"}

// Options configures a scan. The zero value uses the defaults.
type Options struct {
	// Registry provides the adapters; nil means [DefaultRegistry].
	Registry *Registry
	// Concurrency is the number of files parsed in parallel; zero or less
	// means GOMAXPROCS.
	Concurrency int
	// MaxFileSize is the largest file, in bytes, that is parsed; zero or
	// less means [DefaultMaxFileSize].
	MaxFileSize int64
	// MaxEntries is the most directory entries the walk visits; zero or
	// less means [DefaultMaxEntries].
	MaxEntries int
	// MaxDepth is the deepest directory level walked (the target is level
	// 0); zero or less means [DefaultMaxDepth].
	MaxDepth int
	// IgnoreDirs are directory base names that are not walked; nil means
	// [DefaultIgnoreDirs].
	IgnoreDirs []string
	// ParseTimeout bounds the time one adapter may spend on one file; zero
	// or less means [DefaultParseTimeout].
	ParseTimeout time.Duration
	// AllowPartial accepts incomplete coverage. It is recorded in the
	// result so reports can show it prominently.
	AllowPartial bool
	// Acknowledgements are coverage gaps the user accepted, keyed by the
	// slash-separated path relative to the scan root. An acknowledgement is
	// attached to the coverage record of that path only when the file is
	// [domain.FileUnsupported]: files that failed to parse and walk limits
	// cannot be acknowledged. Whether it still applies is decided at
	// report time from its expiry (see [domain.Coverage.ExitReasons]).
	Acknowledgements map[string]domain.Acknowledgement
	// Exclusions are files and directories to leave out of the scan. Their
	// paths must be clean, unique and not inside one another.
	Exclusions []Exclusion
	// Now is the time at which exclusions are checked for expiry; zero
	// means the current time.
	Now time.Time
	// Progress, when set, is updated while the scan runs. Use a new one for
	// every scan.
	Progress *Progress
}

func (o Options) withDefaults() Options {
	if o.Registry == nil {
		o.Registry = DefaultRegistry()
	}
	if o.Concurrency <= 0 {
		o.Concurrency = runtime.GOMAXPROCS(0)
	}
	if o.MaxFileSize <= 0 {
		o.MaxFileSize = DefaultMaxFileSize
	}
	if o.MaxEntries <= 0 {
		o.MaxEntries = DefaultMaxEntries
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	if o.IgnoreDirs == nil {
		o.IgnoreDirs = DefaultIgnoreDirs
	}
	if o.ParseTimeout <= 0 {
		o.ParseTimeout = DefaultParseTimeout
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.Progress == nil {
		o.Progress = new(Progress)
	}
	return o
}

// SkipReason says why a path was not walked or not read.
type SkipReason string

// Skip reasons.
const (
	// SkipSymlink: the path is a symbolic link, which is never followed.
	SkipSymlink SkipReason = "symlink"
	// SkipIgnoredDir: the directory is in the ignore list.
	SkipIgnoredDir SkipReason = "ignored_dir"
	// SkipNotRegular: the path is a special file (pipe, socket, device).
	SkipNotRegular SkipReason = "not_regular"
	// SkipDepthLimit: the directory is deeper than the depth limit and its
	// contents were not walked. This makes the scan incomplete.
	SkipDepthLimit SkipReason = "depth_limit"
	// SkipEntryLimit: the walk stopped at this path because the entry
	// limit was reached. This makes the scan incomplete.
	SkipEntryLimit SkipReason = "entry_limit"
	// SkipUnreadable: the directory could not be read. This makes the scan
	// incomplete.
	SkipUnreadable SkipReason = "unreadable"
	// SkipNotDependencyFile: the file has a name that dependency files
	// share with other texts, and its content is something else.
	SkipNotDependencyFile SkipReason = "not_dependency_file"
)

// Incomplete reports whether a skip of this kind leaves a coverage gap.
func (r SkipReason) Incomplete() bool {
	switch r {
	case SkipDepthLimit, SkipEntryLimit, SkipUnreadable:
		return true
	}
	return false
}

// Skipped is one path that was not walked or read.
type Skipped struct {
	// Path is the slash-separated path relative to the scan root.
	Path string
	// Reason says why it was skipped.
	Reason SkipReason
	// Detail is an optional diagnostic.
	Detail string
}

// Result is the outcome of [Scan].
type Result struct {
	// Coverage lists every candidate file with its status, ordered by path.
	Coverage domain.Coverage
	// Skipped lists the paths that were not walked or read, in walk order,
	// followed by the files that turned out not to be dependency files.
	Skipped []Skipped
	// Graph is the dependency graph merged from every parsed file.
	Graph *graph.Graph
	// Requirements lists the declared dependencies reported by the
	// adapters, deduplicated and ordered by location and name. The
	// unresolved ones have no determined version (low confidence); see
	// [Result.Unresolved].
	Requirements []domain.Requirement
	// Registries lists the registries the files declare for all of their
	// packages, deduplicated and ordered by location.
	Registries []domain.RegistryRef
	// Exclusions says for every entry of [Options.Exclusions], in the same
	// order, what it left out.
	Exclusions []ExclusionOutcome
}

// Unresolved returns the requirements whose version is not determined by
// the scanned files.
func (r *Result) Unresolved() []domain.Requirement {
	var out []domain.Requirement
	for _, q := range r.Requirements {
		if !q.Resolved() {
			out = append(out, q)
		}
	}
	return out
}

// ExitReasons returns the reasons that make the scan incomplete at time
// now: the coverage gaps (see [domain.Coverage.ExitReasons]) and a
// [domain.ReasonScanError] for every skip that leaves a gap. With
// AllowPartial set, only files that failed to parse are returned. A scan
// whose exclusions leave no scanned file also has a reason, whatever
// AllowPartial says: an exclusion narrows a scan, it does not switch it off.
// Reasons are sorted.
func (r *Result) ExitReasons(now time.Time) []domain.ExitReason {
	out := r.Coverage.ExitReasons(now)
	if !r.Coverage.AllowPartial {
		for _, s := range r.Skipped {
			if s.Reason.Incomplete() {
				out = append(out, domain.ExitReason{Code: domain.ReasonScanError, Subject: s.Path})
			}
		}
	}
	if r.ExclusionsApplied() && r.Coverage.Count(domain.FileScanned) == 0 {
		out = append(out, domain.ExitReason{Code: domain.ReasonScopeEmpty, Subject: "scope.exclude"})
	}
	return domain.SortExitReasons(out)
}

// Gaps returns the number of coverage gaps, ignoring AllowPartial: files
// that are unsupported or failed to parse, plus incomplete skips.
func (r *Result) Gaps() int {
	n := r.Coverage.Count(domain.FileUnsupported) + r.Coverage.Count(domain.FileParseError)
	for _, s := range r.Skipped {
		if s.Reason.Incomplete() {
			n++
		}
	}
	return n
}

// candidate is a file that an adapter handles or that is a known format.
type candidate struct {
	path    string
	size    int64
	adapter domain.EcosystemAdapter
	// matchErr is set when an adapter's Handles panicked.
	matchErr error
	format   Format
	known    bool
	// symlink is set for a symbolic link that looks like a candidate.
	symlink bool
	// parser is set for a file that another file names as a dependency file,
	// see [NamedParser]. Its own name does not matter then.
	parser NamedParser
	use    NamedUse
}

// outcome is what became of a candidate.
type outcome struct {
	candidate
	file   domain.FileCoverage
	parsed *domain.ParseResult
	// uses are the exclusions that the parser met.
	uses []int
}

// ErrNotDirectory is returned when the scan target is not a directory.
var ErrNotDirectory = errors.New("scan target is not a directory")

// Scan discovers and parses the manifests and lockfiles below dir. It
// returns an error when dir cannot be opened as a directory, when ctx is
// cancelled, or when the parsed results cannot be merged; coverage gaps
// are not errors but part of the result.
func Scan(ctx context.Context, dir string, opts Options) (*Result, error) {
	opts = opts.withDefaults()
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s: %w", dir, ErrNotDirectory)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	adapters := opts.Registry.Adapters()
	excl := newExclusions(opts.Exclusions, opts.Now)
	cands, skipped, err := walk(ctx, root, adapters, excl, opts)
	if err != nil {
		return nil, err
	}
	// The walk is lexical per directory ("a/b" before "a-b"); sort by the
	// full path so that the coverage order is simple to rely on.
	slices.SortFunc(cands, func(a, b candidate) int { return strings.Compare(a.path, b.path) })

	named := 0
	for i := range cands {
		if !cands[i].format.AnyText {
			named++
		}
	}
	opts.Progress.found(named)
	ctx = withMemo(ctx)
	fsys := &safeFS{root: root, maxSize: opts.MaxFileSize}
	outs, err := processAll(ctx, fsys, cands, excl, opts)
	if err != nil {
		return nil, err
	}
	more, unread, err := included(ctx, fsys, outs, opts)
	if err != nil {
		return nil, err
	}
	if len(more) > 0 {
		opts.Progress.total.Add(int64(len(more)))
		read, err := processAll(ctx, fsys, more, excl, opts)
		if err != nil {
			return nil, err
		}
		outs = replaceOutcomes(outs, read)
	}
	files := make([]domain.FileCoverage, len(outs))
	parsed := make([]*domain.ParseResult, len(outs), len(outs)+1)
	uses := make([][]int, len(outs))
	for i, o := range outs {
		files[i], parsed[i], uses[i] = o.file, o.parsed, o.uses
	}

	g, err := graph.Build(parsed...)
	if err != nil {
		return nil, fmt.Errorf("merge dependency graphs: %w", err)
	}
	paths := make([]string, len(outs))
	for i := range outs {
		paths[i] = outs[i].path
	}
	if len(unread) > 0 {
		parsed = append(parsed, &domain.ParseResult{Requirements: unread})
	}
	files = slices.DeleteFunc(files, func(f domain.FileCoverage) bool {
		switch f.Status {
		case ordinaryText:
			return true
		case notDependencyFile:
		default:
			return false
		}
		skipped = append(skipped, Skipped{Path: f.Path, Reason: SkipNotDependencyFile, Detail: f.Detail})
		return true
	})
	res := &Result{
		Coverage:     domain.Coverage{Files: files, AllowPartial: opts.AllowPartial},
		Skipped:      skipped,
		Graph:        g,
		Requirements: collectRequirements(parsed),
		Registries:   collectRegistries(parsed),
	}
	res.Exclusions = excl.finish(paths, uses)
	if err := res.Coverage.Validate(); err != nil {
		return nil, fmt.Errorf("invalid coverage: %w", err)
	}
	return res, nil
}

// processAll parses the candidates in parallel and returns their outcomes in
// the same order.
func processAll(ctx context.Context, fsys fs.StatFS, cands []candidate, excl *exclusions, opts Options) ([]outcome, error) {
	outs := make([]outcome, len(cands))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(opts.Concurrency, max(len(cands), 1)) {
		wg.Go(func() {
			for i := range jobs {
				o := &outs[i]
				o.candidate = cands[i]
				if len(excl.matched) == 0 {
					o.file, o.parsed = process(ctx, fsys, cands[i], opts)
				} else {
					hidden := newExcludeFS(fsys, excl)
					o.file, o.parsed = process(ctx, hidden, cands[i], opts)
					o.uses = hidden.uses()
					if o.file.Status == domain.FileParseError {
						o.file.Detail = sanitize(o.file.Detail + hidden.note())
					}
				}
				if ack, ok := opts.Acknowledgements[o.file.Path]; ok && o.file.Status == domain.FileUnsupported {
					o.file.Acknowledgement = &ack
				}
				if !cands[i].format.AnyText {
					opts.Progress.done.Add(1)
				}
			}
		})
	}
feed:
	for i := range cands {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return outs, ctx.Err()
}

// notDependencyFile is the status of a candidate that is left out of the
// coverage. It never leaves this package.
const notDependencyFile domain.FileStatus = "not_dependency_file"

// ordinaryText is like notDependencyFile, for a file that nothing but its
// content could have made a dependency file. It is not mentioned at all.
const ordinaryText domain.FileStatus = "ordinary_text"

// process parses one candidate and returns its coverage record and, on
// success, its parse result.
func process(ctx context.Context, fsys fs.FS, c candidate, opts Options) (domain.FileCoverage, *domain.ParseResult) {
	fc := domain.FileCoverage{Path: c.path, Ecosystem: c.format.Ecosystem}
	if c.symlink {
		if c.adapter != nil {
			fc.Ecosystem = c.adapter.Ecosystem()
		}
		fc.Status = domain.FileUnsupported
		fc.Detail = "symbolic link: symbolic links are never followed, scan the file it points to instead"
		return fc, nil
	}
	if c.adapter == nil {
		fc.Status = domain.FileUnsupported
		fc.Detail = c.format.Label + ": no adapter supports this format yet"
		return fc, nil
	}
	fc.Ecosystem = c.adapter.Ecosystem()
	fc.Status = domain.FileParseError
	if c.matchErr != nil {
		fc.Detail = sanitize(c.matchErr.Error())
		return fc, nil
	}
	if c.size > opts.MaxFileSize && c.format.AnyText {
		fc.Status = notDependencyFile
		fc.Detail = fmt.Sprintf("the content was not looked at: %d bytes are too many for a %s", c.size, c.format.Label)
		return fc, nil
	}
	if c.size > opts.MaxFileSize {
		fc.Detail = fmt.Sprintf("file is %d bytes, larger than the limit of %d bytes", c.size, opts.MaxFileSize)
		return fc, nil
	}
	res, err := parse(ctx, fsys, c, opts.ParseTimeout)
	switch {
	case c.format.AnyText && errors.Is(err, domain.ErrNotDependencyFile):
		fc.Status = ordinaryText
		return fc, nil
	case c.format.Uncertain && errors.Is(err, domain.ErrNotDependencyFile):
		fc.Status = notDependencyFile
		fc.Detail = "the content is not that of a " + c.format.Label
		return fc, nil
	case err != nil:
		fc.Detail = sanitize(err.Error())
		return fc, nil
	case res == nil:
		fc.Detail = "adapter returned no result"
		return fc, nil
	}
	for i := range res.Requirements {
		if err := res.Requirements[i].Validate(); err != nil {
			fc.Detail = sanitize(fmt.Sprintf("adapter returned an invalid requirement: %v", err))
			return fc, nil
		}
	}
	fc.Status = domain.FileScanned
	return fc, res
}

// collectRequirements merges the requirements of every result. A file
// that is both scanned on its own and included by another one (pip "-r")
// reports the same requirement twice; duplicates are dropped.
func collectRequirements(parsed []*domain.ParseResult) []domain.Requirement {
	var out []domain.Requirement
	seen := make(map[string]int) // index in out
	for _, r := range parsed {
		if r == nil {
			continue
		}
		for _, q := range r.Requirements {
			id := fmt.Sprintf("%s\x00%d\x00%s\x00%s\x00%s\x00%s", q.Location.Path, q.Location.Line, q.Ecosystem, q.Name, q.Specifier, q.Source)
			if i, ok := seen[id]; ok {
				// Equal declarations can still ask different registries.
				out[i].Registries = domain.MergeRegistries(out[i].Registries, q.Registries)
				continue
			}
			seen[id] = len(out)
			q.Registries = slices.Clone(q.Registries)
			q.Extras = slices.Clone(q.Extras)
			q.Hashes = slices.Clone(q.Hashes)
			out = append(out, q)
		}
	}
	slices.SortStableFunc(out, func(a, b domain.Requirement) int {
		return cmp.Or(
			strings.Compare(a.Location.Path, b.Location.Path),
			cmp.Compare(a.Location.Line, b.Location.Line),
			strings.Compare(a.Name, b.Name),
			strings.Compare(a.Source, b.Source),
		)
	})
	return out
}

// collectRegistries merges the declared registries of every result, like
// [collectRequirements].
func collectRegistries(parsed []*domain.ParseResult) []domain.RegistryRef {
	var out []domain.RegistryRef
	seen := make(map[domain.RegistryRef]bool)
	for _, r := range parsed {
		if r == nil {
			continue
		}
		for _, ref := range r.Registries {
			if !seen[ref] {
				seen[ref] = true
				out = append(out, ref)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b domain.RegistryRef) int {
		return cmp.Or(
			strings.Compare(a.Location.Path, b.Location.Path),
			cmp.Compare(a.Location.Line, b.Location.Line),
			strings.Compare(a.URL, b.URL),
			strings.Compare(a.Covers, b.Covers),
		)
	})
	return out
}

// parse runs the adapter with a timeout and converts a panic into an
// error. If the adapter ignores the timeout, parse stops waiting for it;
// its goroutine finishes in the background and its result is discarded.
func parse(ctx context.Context, fsys fs.FS, c candidate, timeout time.Duration) (*domain.ParseResult, error) {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type outcome struct {
		res *domain.ParseResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if v := recover(); v != nil {
				done <- outcome{err: fmt.Errorf("adapter %s panicked: %v", adapterName(c.adapter), v)}
			}
		}()
		read := c.adapter.Parse
		if c.parser != nil {
			read = func(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
				return c.parser.ParseNamed(ctx, fsys, p, c.use)
			}
		}
		res, err := read(pctx, fsys, c.path)
		done <- outcome{res: res, err: err}
	}()
	select {
	case o := <-done:
		if o.err == nil && pctx.Err() != nil && ctx.Err() == nil {
			// Finished, but after the deadline: do not trust a result
			// that may have been cut short.
			return nil, fmt.Errorf("parsing timed out after %s", timeout)
		}
		return o.res, o.err
	case <-pctx.Done():
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("parsing timed out after %s", timeout)
	}
}

// walk lists the candidate files below the root in lexical order, without
// the excluded ones.
func walk(ctx context.Context, root *os.Root, adapters []domain.EcosystemAdapter, excl *exclusions, opts Options) ([]candidate, []Skipped, error) {
	var (
		cands   []candidate
		skipped []Skipped
		entries int
	)
	ignore := make(map[string]bool, len(opts.IgnoreDirs))
	for _, d := range opts.IgnoreDirs {
		ignore[d] = true
	}
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			if p == "." {
				return err
			}
			skipped = append(skipped, Skipped{Path: p, Reason: SkipUnreadable, Detail: sanitize(err.Error())})
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p == "." {
			return nil
		}
		entries++
		opts.Progress.entries.Store(int64(entries))
		if entries > opts.MaxEntries {
			skipped = append(skipped, Skipped{Path: p, Reason: SkipEntryLimit,
				Detail: fmt.Sprintf("the walk stopped after %d entries", opts.MaxEntries)})
			return fs.SkipAll
		}
		mode := d.Type()
		if !d.IsDir() || !ignore[d.Name()] {
			if e := excl.match(p, d.IsDir()); e != nil {
				if d.IsDir() {
					return cmp.Or(excl.list(ctx, root.FS(), e, adapters, ignore, opts), fs.SkipDir)
				}
				if mode.IsRegular() || mode&fs.ModeSymlink != 0 {
					e.add(adapters, p)
				}
				return nil
			}
		}
		switch {
		case mode&fs.ModeSymlink != 0:
			skipped = append(skipped, Skipped{Path: p, Reason: SkipSymlink})
			c := candidate{path: p, symlink: true}
			c.adapter, _ = matchAdapter(adapters, p)
			c.format, c.known = Classify(p)
			if c.adapter != nil && !c.format.AnyText || c.known && !c.format.Uncertain {
				cands = append(cands, c)
			}
			return nil
		case d.IsDir():
			if ignore[d.Name()] {
				skipped = append(skipped, Skipped{Path: p, Reason: SkipIgnoredDir})
				return fs.SkipDir
			}
			if depth := strings.Count(p, "/") + 1; depth > opts.MaxDepth {
				skipped = append(skipped, Skipped{Path: p, Reason: SkipDepthLimit,
					Detail: fmt.Sprintf("deeper than the limit of %d levels", opts.MaxDepth)})
				return fs.SkipDir
			}
			return nil
		case !mode.IsRegular():
			skipped = append(skipped, Skipped{Path: p, Reason: SkipNotRegular})
			return nil
		}
		c := candidate{path: p}
		c.adapter, c.matchErr = matchAdapter(adapters, p)
		c.format, c.known = Classify(p)
		if c.adapter == nil && (!c.known || c.format.Uncertain) {
			return nil
		}
		if c.adapter != nil {
			info, err := d.Info()
			if err != nil {
				c.matchErr = err
			} else {
				c.size = info.Size()
			}
		}
		cands = append(cands, c)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return cands, skipped, nil
}

// matchAdapter returns the first adapter that handles p; see
// [Registry.Match].
func matchAdapter(adapters []domain.EcosystemAdapter, p string) (domain.EcosystemAdapter, error) {
	for _, a := range adapters {
		ok, err := handles(a, p)
		if err != nil {
			return a, err
		}
		if ok {
			return a, nil
		}
	}
	return nil, nil
}

// sanitize makes a diagnostic safe to store and print: credentials in URLs
// are removed, control characters are replaced and the text is truncated to
// maxDetail bytes.
func sanitize(s string) string {
	s = registryurl.RedactText(s)
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > maxDetail {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
