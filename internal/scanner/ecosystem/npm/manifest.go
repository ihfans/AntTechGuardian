// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// manifest holds the dependency declarations of a package.json.
type manifest struct {
	deps, dev, optional, peer map[string]string
	lines                     map[string]int // line of each declaration, by group and name
}

// manifestGroups maps the package.json fields that declare dependencies
// to the scope they give.
var manifestGroups = map[string]domain.Scope{
	"dependencies":         domain.ScopeProd,
	"devDependencies":      domain.ScopeDev,
	"optionalDependencies": domain.ScopeOptional,
	"peerDependencies":     domain.ScopePeer,
}

// parseManifest reads the dependency declarations of a package.json. The
// other fields are not interpreted, but the document must be valid JSON
// with unique keys, and every declaration must map a valid package name
// to a string.
func parseManifest(data []byte) (*manifest, error) {
	d := newDoc(data)
	r := d.reader(0, int64(len(data)))
	m := &manifest{lines: make(map[string]int)}
	err := r.object("package.json", func(key string, _ int) error {
		scope, ok := manifestGroups[key]
		if !ok {
			var skip json.RawMessage
			return r.value(key, &skip)
		}
		group := make(map[string]string)
		err := r.object(key, func(name string, line int) error {
			if err := checkName(name); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			var spec string
			if err := r.value(fmt.Sprintf("%s[%q]", key, name), &spec); err != nil {
				return err
			}
			group[name] = spec
			m.lines[string(scope)+"\x00"+name] = line
			return nil
		})
		switch scope {
		case domain.ScopeProd:
			m.deps = group
		case domain.ScopeDev:
			m.dev = group
		case domain.ScopeOptional:
			m.optional = group
		case domain.ScopePeer:
			m.peer = group
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := r.end(); err != nil {
		return nil, err
	}
	return m, nil
}

// declarations lists the declared dependencies with their lines.
func (m *manifest) declarations() []decl {
	out := declarations(m.deps, m.optional, m.peer, m.dev, true)
	for i := range out {
		out[i].line = m.lines[string(out[i].scope)+"\x00"+out[i].name]
	}
	return out
}

// lockfileNames are the lockfiles, of any package manager, that make a
// package.json next to them redundant.
var lockfileNames = []string{
	lockfileName, shrinkwrapName, "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb",
}

// exists reports whether name may exist in fsys. Anything but a clean
// "does not exist" counts as present: a lockfile that is a symbolic link
// or unreadable is reported by the scan on its own, and the manifest
// must not double-count its dependencies.
func exists(fsys fs.FS, name string) bool {
	_, err := fs.Stat(fsys, name)
	return !errors.Is(err, fs.ErrNotExist)
}

// siblingManifest reads the package.json next to a lockfile, or returns
// nil when there is none.
func siblingManifest(ctx context.Context, fsys fs.FS, lockPath string) (*manifest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p := path.Join(path.Dir(lockPath), manifestName)
	data, err := fs.ReadFile(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	m, err := parseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return m, nil
}

// parseManifestFile parses a package.json. See the package documentation
// for when it reports dependencies. The registries are those of the
// settings files that apply when it declares an exact version.
func parseManifestFile(ctx context.Context, fsys fs.FS, p string, data []byte) (*domain.DependencyGraph, []domain.RegistryRef, error) {
	m, err := parseManifest(data)
	if err != nil {
		return nil, nil, err
	}
	g := domain.NewDependencyGraph()
	dir := path.Dir(p)
	for _, name := range lockfileNames {
		if exists(fsys, path.Join(dir, name)) {
			return g, nil, nil
		}
	}
	if covered, err := coveredByWorkspace(ctx, fsys, dir); err != nil {
		return nil, nil, err
	} else if covered {
		return g, nil, nil
	}
	var reqs []requested
	pinned := false
	for _, d := range m.declarations() {
		r, err := request(d)
		if err != nil {
			return nil, nil, err
		}
		if localSpec(r.spec) {
			continue // first-party code, not a package
		}
		pinned = pinned || r.version != ""
		reqs = append(reqs, r)
	}
	var ps pinScope
	if pinned {
		if ps, err = readPinScope(ctx, fsys, dir); err != nil {
			return nil, nil, err
		}
	}
	for _, r := range reqs {
		version := r.version
		if version != "" && !ps.decides(r) {
			version = ""
		}
		pkg, err := newPackage(r.name, cmp.Or(version, r.spec), r.scope, domain.Location{Path: p, Line: r.line})
		if err != nil {
			return nil, nil, err
		}
		pkg.Unresolved = version == ""
		if err := addRoot(g, pkg, r.scope); err != nil {
			return nil, nil, err
		}
	}
	return g, ps.registries, nil
}

// coveredByWorkspace reports whether an npm lockfile in an ancestor
// directory describes dir: as a location of its "packages" object
// (versions 2 and 3, which is how npm records workspace members and
// linked directories) or as the "file:" target of a top-level dependency
// (version 1), or whether a lockfile of another package manager registered
// with [RegisterWorkspaceLockfile] lists dir as a workspace member.
func coveredByWorkspace(ctx context.Context, fsys fs.FS, dir string) (bool, error) {
	for anc := dir; anc != "."; {
		anc = path.Dir(anc)
		rel := strings.TrimPrefix(dir, anc+"/")
		if anc == "." {
			rel = dir
		}
		for _, name := range []string{shrinkwrapName, lockfileName} {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			data, err := fs.ReadFile(fsys, path.Join(anc, name))
			if err != nil {
				continue // missing, or reported by the scan on its own
			}
			if slices.Contains(lockLocations(data), rel) {
				return true, nil
			}
		}
		for _, w := range workspaceLockfiles {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			data, err := fs.ReadFile(fsys, path.Join(anc, w.name))
			if err != nil {
				continue // missing, or reported by the scan on its own
			}
			if slices.Contains(cleanMembers(w.members(fsys, anc, data)), rel) {
				return true, nil
			}
		}
	}
	return false, nil
}

// lockLocations returns the local directories a lockfile describes: the
// keys of its "packages" object and the "file:" directories of its
// top-level "dependencies". It returns nil if the lockfile cannot be
// read; other values are skipped without being interpreted.
func lockLocations(data []byte) []string {
	d := newDoc(data)
	r := d.reader(0, int64(len(data)))
	var locs []string
	err := r.object("lockfile", func(key string, _ int) error {
		switch key {
		case "packages":
			return r.object(key, func(loc string, _ int) error {
				locs = append(locs, loc)
				var skip json.RawMessage
				return r.value(loc, &skip)
			})
		case "dependencies":
			var deps map[string]struct {
				Version string `json:"version"`
			}
			if err := r.value(key, &deps); err != nil {
				return err
			}
			for _, e := range deps {
				if dir, ok := strings.CutPrefix(e.Version, "file:"); ok && !tarballPath(dir) {
					locs = append(locs, path.Clean(dir))
				}
			}
			return nil
		default:
			var skip json.RawMessage
			return r.value(key, &skip)
		}
	})
	if err != nil {
		return nil
	}
	return locs
}
