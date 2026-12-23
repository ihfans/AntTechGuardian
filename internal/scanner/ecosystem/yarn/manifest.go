// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// maxWorkspaceDirs bounds the directories visited to expand the
// workspace patterns of one project. It is a variable for tests.
var maxWorkspaceDirs = 20000

// maxWorkspaceDepth bounds the depth of a "**" workspace pattern.
const maxWorkspaceDepth = 16

// readManifest reads and parses the package.json at p, or returns nil
// when there is none.
func readManifest(fsys fs.FS, p string) (*npm.Manifest, error) {
	data, err := fs.ReadFile(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	m, err := npm.ParseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return m, nil
}

// expandWorkspaces returns the workspace members of the project in dir:
// the directories, relative to dir, that the "workspaces" patterns match
// and that hold a package.json. Patterns are matched segment by segment
// with [path.Match]; "**" matches any number of directories, and a
// pattern starting with "!" excludes the directories it matches.
// node_modules directories are never members.
func expandWorkspaces(ctx context.Context, fsys fs.FS, dir string, patterns []string) ([]string, error) {
	visited := 0
	include := make(map[string]bool)
	exclude := make(map[string]bool)
	for _, pat := range patterns {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target := include
		if p, ok := strings.CutPrefix(pat, "!"); ok {
			target, pat = exclude, p
		}
		pat = strings.TrimPrefix(strings.TrimSuffix(pat, "/"), "./")
		clean, err := cleanRelative(pat)
		if err != nil {
			return nil, fmt.Errorf("workspace pattern %q: %w", pat, err)
		}
		if _, err := path.Match(clean, ""); err != nil {
			return nil, fmt.Errorf("workspace pattern %q: %w", pat, err)
		}
		var segs []string
		if clean != "." {
			segs = strings.Split(clean, "/")
		}
		if err := matchDirs(fsys, dir, ".", segs, 0, &visited, target); err != nil {
			return nil, err
		}
	}
	var out []string
	for m := range include {
		if exclude[m] || m == "." {
			continue
		}
		if _, err := fs.Stat(fsys, path.Join(dir, m, manifestName)); err != nil {
			continue
		}
		out = append(out, m)
	}
	slices.Sort(out)
	return out, nil
}

// matchDirs adds to out the directories below dir/rel that the remaining
// pattern segments match.
func matchDirs(fsys fs.FS, dir, rel string, segs []string, depth int, visited *int, out map[string]bool) error {
	if len(segs) == 0 {
		out[rel] = true
		return nil
	}
	if depth > maxWorkspaceDepth {
		return nil
	}
	*visited++
	if *visited > maxWorkspaceDirs {
		return fmt.Errorf("workspace patterns match more than %d directories", maxWorkspaceDirs)
	}
	seg := segs[0]
	if seg == "**" {
		// Zero directories, or one more directory with "**" still in
		// effect.
		if err := matchDirs(fsys, dir, rel, segs[1:], depth, visited, out); err != nil {
			return err
		}
	}
	if !strings.ContainsAny(seg, "*?[\\") {
		next := path.Join(rel, seg)
		if fi, err := fs.Stat(fsys, path.Join(dir, next)); err == nil && fi.IsDir() && seg != "node_modules" {
			return matchDirs(fsys, dir, next, segs[1:], depth+1, visited, out)
		}
		return nil
	}
	ents, err := fs.ReadDir(fsys, path.Join(dir, rel))
	if errors.Is(err, fs.ErrNotExist) {
		return nil // no members there
	}
	if err != nil {
		return err
	}
	for _, ent := range ents {
		name := ent.Name()
		if !ent.IsDir() || name == "node_modules" || strings.HasPrefix(name, ".") {
			continue
		}
		next := path.Join(rel, name)
		if seg == "**" {
			if err := matchDirs(fsys, dir, next, segs, depth+1, visited, out); err != nil {
				return err
			}
			continue
		}
		if ok, _ := path.Match(seg, name); ok {
			if err := matchDirs(fsys, dir, next, segs[1:], depth+1, visited, out); err != nil {
				return err
			}
		}
	}
	return nil
}
