// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"bytes"
	"cmp"
	"container/heap"
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/gitrepo"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// Statuses of an [Exposure].
const (
	// HistoryKnown: the commit that introduced the version was found.
	HistoryKnown = "known"
	// HistoryUnknown: it was not; Reason says why.
	HistoryUnknown = "unknown"
)

// Reasons why the date is unknown, or why older history was not examined.
const (
	ReasonNoRepository = "no_repository"
	ReasonGitFile      = "git_file"
	ReasonUnsupported  = "unsupported_repository"
	ReasonNoCommits    = "no_commits"
	ReasonUntracked    = "untracked"
	ReasonUncommitted  = "uncommitted"
	ReasonShallow      = "shallow_clone"
	ReasonMissing      = "missing_objects"
	ReasonCorrupt      = "corrupt_repository"
	ReasonLimit        = "limit"
	ReasonUnreadable   = "unreadable_revision"
	ReasonDate         = "implausible_date"
	ReasonFailed       = "failed"
)

// CommitRef names a commit. The times are those recorded in the commit,
// which its creator can choose.
type CommitRef struct {
	Commit    string
	Committed time.Time
	Authored  time.Time
}

// Exposure says since when one lockfile has contained a package version,
// according to the history of the checked-out commit.
type Exposure struct {
	// Path is the lockfile, relative to the scan target.
	Path   string
	Status string
	Reason string
	// Introduced is the oldest commit that added the version, set when
	// Status is known. Introductions counts such commits: a version can be
	// added on several branches, or again after a removal.
	Introduced    *CommitRef
	Introductions int
	// FileAdded is true when that commit also added the lockfile, so the
	// version may have been in use before it was recorded there.
	FileAdded bool
	// Seen is the oldest examined commit that contains the version, set
	// when Status is unknown. The version was present by then, possibly
	// much earlier.
	Seen *CommitRef
	// Incomplete is the reason why some older history was not examined;
	// empty when all of it was.
	Incomplete string
	// Examined counts the examined commits.
	Examined int
}

// Limits of the history search.
const (
	maxCommits  = 20_000
	historyTime = 10 * time.Second
)

// firstGitCommit is before the first commit ever made with git; an older
// commit date is a mistake, an import or a forgery.
var firstGitCommit = time.Date(2005, 4, 7, 0, 0, 0, 0, time.UTC)

// target is a package version searched for in one lockfile.
type target struct {
	eco     domain.Ecosystem
	nameKey string
	version string
}

func (t target) is(p *domain.Package) bool {
	return p.Ecosystem == t.eco && p.Version == t.version && domain.PackageNameKey(p.Ecosystem, p.Name) == t.nameKey
}

func (t target) in(res *domain.ParseResult) bool {
	return slices.ContainsFunc(res.Graph.Keys(), func(key string) bool {
		p, _ := res.Graph.Package(key)
		return t.is(p)
	}) || slices.ContainsFunc(res.Requirements, func(r domain.Requirement) bool {
		if r.Resolved() || r.Ecosystem != t.eco {
			return false
		}
		p, err := r.AsPackage()
		return err == nil && t.is(p)
	})
}

// query asks for the exposure of targets in one file of a repository.
type query struct {
	path    string // relative to the work tree
	targets []target
	out     []*Exposure
	// excluded, when set, reports the paths of the work tree that were left
	// out of the scan.
	excluded func(name string) bool
}

// historyReason maps an error of gitrepo to a reason.
func historyReason(err error) string {
	switch {
	case errors.Is(err, gitrepo.ErrNotRepository):
		return ReasonNoRepository
	case errors.Is(err, gitrepo.ErrGitFile):
		return ReasonGitFile
	case errors.Is(err, gitrepo.ErrUnsupported):
		return ReasonUnsupported
	case errors.Is(err, gitrepo.ErrNoCommits):
		return ReasonNoCommits
	case errors.Is(err, gitrepo.ErrMissing):
		return ReasonMissing
	case errors.Is(err, gitrepo.ErrLimit), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return ReasonLimit
	case errors.Is(err, gitrepo.ErrCorrupt):
		return ReasonCorrupt
	}
	return ReasonFailed
}

// workTree returns the directory whose .git governs the file at rel below
// dir, and the slash-separated path of the file inside it. The nearest .git
// entry decides, even when it cannot be used: the history of an outer
// repository does not describe the files of an inner one.
func workTree(dir, rel string) (root, file string, err error) {
	full := filepath.Join(dir, filepath.FromSlash(rel))
	for d := filepath.Dir(full); ; d = filepath.Dir(d) {
		_, err := os.Lstat(filepath.Join(d, ".git"))
		if err == nil {
			r, err := filepath.Rel(d, full)
			return d, filepath.ToSlash(r), err
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", "", err
		}
		if d == filepath.Dir(d) {
			return "", "", gitrepo.ErrNotRepository
		}
	}
}

// traceAll fills the exposures of the queries, grouped by repository.
func traceAll(ctx context.Context, repos map[string][]*query) error {
	tctx, cancel := context.WithTimeout(ctx, historyTime)
	defer cancel()
	for _, dir := range sortedKeys(repos) {
		qs := repos[dir]
		err := func() error {
			repo, err := gitrepo.Open(dir)
			if err != nil {
				return err
			}
			defer repo.Close()
			return trace(tctx, repo, qs, maxCommits)
		}()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			for _, q := range qs {
				for _, e := range q.out {
					*e = Exposure{Path: e.Path, Status: HistoryUnknown, Reason: historyReason(err)}
				}
			}
		}
	}
	return nil
}

// presence says whether a commit contains a target.
type presence int8

const (
	unknown presence = iota
	absent
	present
)

// node is a commit of the walk. A commit that was not examined has no
// states.
type node struct {
	commit *gitrepo.Commit
	states [][]presence
	// hasFile says per query whether the file exists.
	hasFile []bool
	// reasons says per query why states are unknown.
	reasons []string
	// gap is the reason why the parents were not followed.
	gap string
}

type commitQueue []*node

func (q commitQueue) Len() int { return len(q) }
func (q commitQueue) Less(i, j int) bool {
	a, b := q[i].commit, q[j].commit
	if !a.Committed.Equal(b.Committed) {
		return a.Committed.After(b.Committed)
	}
	return bytes.Compare(a.Hash[:], b.Hash[:]) < 0
}
func (q commitQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *commitQueue) Push(x any)   { *q = append(*q, x.(*node)) }
func (q *commitQueue) Pop() any {
	old := *q
	n := old[len(old)-1]
	*q = old[:len(old)-1]
	return n
}

// trace walks the history of the checked-out commit, newest first, and
// decides for every commit which targets its version of the file contains.
// Whatever could not be examined stays unknown.
func trace(ctx context.Context, repo *gitrepo.Repo, qs []*query, limit int) error {
	headHash, err := repo.Head()
	if err != nil {
		return err
	}
	headCommit, err := repo.Commit(ctx, headHash)
	if err != nil {
		return err
	}
	head := &node{commit: headCommit}
	nodes := map[gitrepo.Hash]*node{headHash: head}
	missing := map[gitrepo.Hash]string{}
	queue := &commitQueue{head}
	parsers := make([]*fileHistory, len(qs))
	for i, q := range qs {
		parsers[i] = &fileHistory{query: q, results: map[string][]parsedRevision{}}
	}
	examined := 0
	for queue.Len() > 0 && examined < limit && ctx.Err() == nil {
		n := heap.Pop(queue).(*node)
		tree := repo.TreeFS(ctx, n.commit.Tree)
		for _, p := range parsers {
			st, has, reason := p.examine(ctx, tree)
			n.states = append(n.states, st)
			n.hasFile = append(n.hasFile, has)
			n.reasons = append(n.reasons, reason)
		}
		examined++
		if repo.IsShallow(n.commit.Hash) {
			n.gap = ReasonShallow
			continue
		}
		for _, ph := range n.commit.Parents {
			if nodes[ph] != nil || missing[ph] != "" {
				continue
			}
			c, err := repo.Commit(ctx, ph)
			if err != nil {
				missing[ph] = historyReason(err)
				continue
			}
			pn := &node{commit: c}
			nodes[ph] = pn
			heap.Push(queue, pn)
		}
	}
	for qi, q := range qs {
		for ti, e := range q.out {
			summarize(e, nodes, missing, head, qi, ti)
			e.Examined = examined
		}
	}
	return nil
}

// summarize derives the exposure of one target from the examined commits.
func summarize(e *Exposure, nodes map[gitrepo.Hash]*node, missing map[gitrepo.Hash]string, head *node, qi, ti int) {
	state := func(n *node) (presence, string) {
		if n == nil || n.states == nil {
			return unknown, ReasonLimit
		}
		return n.states[qi][ti], n.reasons[qi]
	}
	var (
		intros   []*node
		seen     []*node
		frontier string
	)
	// A fixed order, so that the reported reason does not vary.
	all := slices.SortedFunc(maps.Values(nodes), func(a, b *node) int {
		return bytes.Compare(a.commit.Hash[:], b.commit.Hash[:])
	})
	for _, n := range all {
		st, why := state(n)
		if st == unknown {
			e.Incomplete = cmp.Or(e.Incomplete, why)
		}
		gap := n.gap
		anyPresent := false
		for _, ph := range n.commit.Parents {
			if n.gap != "" {
				break
			}
			if r := missing[ph]; r != "" {
				gap = cmp.Or(gap, r)
				continue
			}
			ps, why := state(nodes[ph])
			if ps == unknown {
				gap = cmp.Or(gap, why)
			}
			anyPresent = anyPresent || ps == present
		}
		if n.states != nil {
			e.Incomplete = cmp.Or(e.Incomplete, gap)
		}
		if st != present {
			continue
		}
		seen = append(seen, n)
		switch {
		case gap != "":
			frontier = cmp.Or(frontier, gap)
		case !anyPresent:
			intros = append(intros, n)
		}
	}
	oldest := func(ns []*node) *node {
		return slices.MinFunc(ns, func(a, b *node) int {
			return cmp.Or(a.commit.Committed.Compare(b.commit.Committed), bytes.Compare(a.commit.Hash[:], b.commit.Hash[:]))
		})
	}
	ref := func(n *node) *CommitRef {
		return &CommitRef{Commit: n.commit.Hash.String(), Committed: n.commit.Committed, Authored: n.commit.Authored}
	}
	e.Status = HistoryUnknown
	if len(seen) > 0 {
		e.Seen = ref(oldest(seen))
	}
	switch st, why := state(head); {
	case st == unknown:
		e.Reason = why
		return
	case st == absent && !head.hasFile[qi]:
		e.Reason = ReasonUntracked
		return
	case st == absent:
		e.Reason = ReasonUncommitted
		return
	case frontier != "":
		e.Reason = frontier
		return
	}
	first := oldest(intros)
	if t := first.commit.Committed; t.Before(firstGitCommit) || t.After(time.Now().Add(24*time.Hour)) {
		e.Reason = ReasonDate
		return
	}
	e.Status, e.Reason, e.Seen = HistoryKnown, "", nil
	e.Introduced, e.Introductions = ref(first), len(intros)
	e.FileAdded = !slices.ContainsFunc(first.commit.Parents, func(h gitrepo.Hash) bool { return nodes[h].hasFile[qi] })
}

// fileHistory parses the revisions of one file, each distinct one once.
type fileHistory struct {
	query *query
	// results holds the parsed revisions by the signature of the file. A
	// parser may read more files, so each result lists what it depends on.
	results map[string][]parsedRevision
	// literal says per target that the checked-out revision spells the
	// version the way the parser reports it. Older revisions without that
	// text then need no parsing, which is most of the work.
	literal []bool
}

type parsedRevision struct {
	reads  map[string]string
	states []presence
	reason string
}

// examine returns which targets the file of a commit contains, whether the
// file exists, and why the states are unknown.
func (h *fileHistory) examine(ctx context.Context, tree *gitrepo.TreeFS) (states []presence, exists bool, reason string) {
	fill := func(p presence) []presence {
		out := make([]presence, len(h.query.targets))
		for i := range out {
			out[i] = p
		}
		return out
	}
	sig, err := tree.Signature(h.query.path)
	if err != nil {
		return fill(unknown), true, historyReason(err)
	}
	if sig == "" {
		return fill(absent), false, ""
	}
	for _, r := range h.results[sig] {
		same := true
		for name, want := range r.reads {
			if got, err := tree.Signature(name); err != nil || got != want {
				same = false
				break
			}
		}
		if same {
			return r.states, true, r.reason
		}
	}
	rev := parsedRevision{states: fill(absent)}
	data, err := fs.ReadFile(tree, h.query.path)
	if err != nil {
		data = nil // the parser meets the same error and reports it
	}
	if h.literal != nil && data != nil {
		possible := false
		for i, t := range h.query.targets {
			possible = possible || !h.literal[i] || bytes.Contains(data, []byte(t.version))
		}
		if !possible {
			h.results[sig] = append(h.results[sig], rev)
			return rev.states, true, ""
		}
	}
	var fsys fs.FS = tree
	if h.query.excluded != nil {
		fsys = scanner.HideFS(tree, h.query.excluded)
	}
	res, err := scanner.ParseFile(ctx, fsys, h.query.path)
	switch {
	case ctx.Err() != nil:
		return fill(unknown), true, ReasonLimit
	case err != nil:
		rev.states, rev.reason = fill(unknown), ReasonUnreadable
		for _, known := range []error{gitrepo.ErrMissing, gitrepo.ErrCorrupt, gitrepo.ErrLimit} {
			if errors.Is(err, known) {
				rev.reason = historyReason(err)
			}
		}
	default:
		for i, t := range h.query.targets {
			if t.in(res) {
				rev.states[i] = present
			}
		}
	}
	if h.literal == nil {
		h.literal = make([]bool, len(h.query.targets))
		for i, t := range h.query.targets {
			h.literal[i] = rev.states[i] == present && bytes.Contains(data, []byte(t.version))
		}
	}
	rev.reads = tree.Reads()
	h.results[sig] = append(h.results[sig], rev)
	return rev.states, true, rev.reason
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
