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
	ParseNamed(ctx context.Context, fsys fs.FS, path string) (*domain.ParseResult, error)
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
// ordered by path, and entries for those that are not read either.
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
	for i := range outs {
		if outs[i].parsed == nil {
			continue
		}
		for _, r := range outs[i].parsed.Includes {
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
				unread = append(unread, UnresolvedInclude(r, reason))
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
