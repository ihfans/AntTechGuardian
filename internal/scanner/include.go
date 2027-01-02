// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// NamedParser is implemented by adapters that can read a file whatever it is
// called, because another file names it as a dependency file of the ecosystem.
type NamedParser interface {
	// ParseNamed is like Parse of [domain.EcosystemAdapter], but does not ask
	// whether path is a dependency file. It must not return
	// [domain.ErrNotDependencyFile].
	ParseNamed(ctx context.Context, fsys fs.FS, path string, use NamedUse) (*domain.ParseResult, error)
}

// NamedUse is how the files that name a file use it.
type NamedUse struct {
	// Constraint is set when it only limits the versions of what others
	// install.
	Constraint bool
	// Constraints are the paths of the constraints files that apply to it, one
	// list for each way in which it is installed. An empty one stands for an
	// installation without any. A constraints file that cannot be read is
	// reported on its own and must not hide what this file installs.
	Constraints [][]string
}

// namedUse collects the uses of one file.
type namedUse struct {
	installed bool
	sets      [][]string
}

// use returns the uses of a file. Constraints files that are not read count as
// if they were not named.
func (n *namedUse) use(settled map[string]bool) NamedUse {
	out := NamedUse{Constraint: !n.installed}
	constrained := false
	for _, set := range n.sets {
		set = slices.DeleteFunc(slices.Clone(set), func(p string) bool { return !settled[p] })
		constrained = constrained || len(set) > 0
		out.Constraints = append(out.Constraints, set)
	}
	if !constrained {
		out.Constraints = nil
	}
	slices.SortFunc(out.Constraints, slices.Compare)
	out.Constraints = slices.CompactFunc(out.Constraints, slices.Equal)
	return out
}

// maxIncluded bounds the files that are only read because others name them.
const maxIncluded = 1000

// UnresolvedInclude returns the entry for a named file that is not read, and
// whose packages are therefore not known.
func UnresolvedInclude(r domain.FileReference, reason string) domain.Requirement {
	return domain.Requirement{
		Ecosystem: r.Ecosystem, Kind: domain.RequirementPath,
		Source: r.Name + " (" + reason + ")", Location: r.Location,
	}
}

// included returns the files that the outcomes name and that were not read,
// ordered by path, and entries for those that are not read either. A file that
// was read is returned as well when constraints apply to it where it is named.
func included(ctx context.Context, fsys *safeFS, outs []outcome, opts Options) ([]candidate, []domain.Requirement, error) {
	settled := map[string]bool{}
	for i := range outs {
		switch outs[i].file.Status {
		case ordinaryText, notDependencyFile:
		default:
			settled[outs[i].path] = true
		}
	}
	var more []candidate
	var unread []domain.Requirement
	names := map[string]map[string]bool{}
	uses := map[string]*namedUse{}
	for i := range outs {
		if outs[i].parsed == nil {
			continue
		}
		for _, r := range outs[i].parsed.Includes {
			if uses[r.Path] == nil {
				uses[r.Path] = &namedUse{}
			}
			if u := uses[r.Path]; !r.Constraint {
				u.installed = true
				u.sets = append(u.sets, r.Constraints)
			}
			if settled[r.Path] {
				continue
			}
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			info, err := fsys.Stat(r.Path)
			reason := ""
			switch {
			case slices.ContainsFunc(strings.Split(path.Dir(r.Path), "/"), func(e string) bool { return slices.Contains(opts.IgnoreDirs, e) }):
				reason = "in a directory that is not scanned"
			case errors.Is(err, fs.ErrNotExist), err == nil && !spelled(fsys, r.Path, names):
				reason = "not among the scanned files"
			case len(more) >= maxIncluded:
				reason = "too many files are named"
			}
			if reason != "" {
				if !r.Constraint { // it installs nothing
					unread = append(unread, UnresolvedInclude(r, reason))
				}
				continue
			}
			settled[r.Path] = true
			c := candidate{path: r.Path, symlink: errors.Is(err, ErrSymlink), format: Format{Ecosystem: r.Ecosystem, Label: "dependency file"}}
			if err == nil {
				c.size = info.Size()
			}
			for _, a := range opts.Registry.Adapters() {
				if p, ok := a.(NamedParser); ok && a.Ecosystem() == r.Ecosystem {
					c.adapter, c.parser = a, p
					break
				}
			}
			more = append(more, c)
		}
	}
	for i := range more {
		more[i].use = uses[more[i].path].use(settled)
	}
	for i := range outs {
		if u := uses[outs[i].path]; u != nil && outs[i].parsed != nil {
			c := outs[i].candidate
			if p, ok := c.adapter.(NamedParser); ok {
				if c.use = u.use(settled); len(c.use.Constraints) > 0 {
					c.parser = p
					more = append(more, c)
				}
			}
		}
	}
	slices.SortFunc(more, func(a, b candidate) int { return strings.Compare(a.path, b.path) })
	return more, unread, nil
}

// spelled reports whether p is spelled like on disk, so that a scan has the
// same result on a file system that ignores letter case. names caches the
// directories that were listed.
func spelled(fsys fs.FS, p string, names map[string]map[string]bool) bool {
	for ; p != "."; p = path.Dir(p) {
		dir := path.Dir(p)
		list, ok := names[dir]
		if !ok {
			entries, err := fs.ReadDir(fsys, dir)
			if err != nil {
				return true // the file is there, and reading it decides
			}
			list = make(map[string]bool, len(entries))
			for _, e := range entries {
				list[e.Name()] = true
			}
			names[dir] = list
		}
		if !list[path.Base(p)] {
			return false
		}
	}
	return true
}

// replaceOutcomes merges two lists that are ordered by path. The outcomes of
// read replace those of the same path.
func replaceOutcomes(outs, read []outcome) []outcome {
	for _, o := range read {
		i, found := slices.BinarySearchFunc(outs, o.path, func(e outcome, p string) int { return strings.Compare(e.path, p) })
		if found {
			outs[i] = o
		} else {
			outs = slices.Insert(outs, i, o)
		}
	}
	return outs
}
