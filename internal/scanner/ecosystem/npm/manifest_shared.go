// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"encoding/json"
	"fmt"
	"io/fs"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Manifest is the part of a package.json that the adapters of the npm
// ecosystem read: the package name, the workspace patterns and the
// dependency declarations.
type Manifest struct {
	// Name is the "name" field, or empty when there is none.
	Name string
	// Workspaces lists the workspace patterns of the "workspaces" field,
	// in either of its forms: an array of patterns, or an object whose
	// "packages" field is that array.
	Workspaces []string
	// Dependencies, DevDependencies, OptionalDependencies and
	// PeerDependencies map package names to the declared specifiers.
	Dependencies, DevDependencies, OptionalDependencies, PeerDependencies map[string]string
	// Resolutions lists the entries of the "resolutions" field (Yarn's
	// dependency overrides) in document order.
	Resolutions []Resolution

	lines map[string]int
}

// Resolution is one entry of the "resolutions" field: a pattern naming
// the dependencies it applies to, and the specifier that replaces theirs.
type Resolution struct {
	Pattern, Spec string
	Line          int
}

// Declaration is one dependency declaration of a manifest.
type Declaration struct {
	Name, Spec string
	Scope      domain.Scope
	// Line is the line of the declaration in the package.json.
	Line int
}

// ParseManifest reads a package.json as strictly as the npm adapter does
// (valid JSON, unique keys, valid package names, string specifiers), and
// additionally requires "name" to be a string, "workspaces" to be an
// array of strings or an object with such a "packages" array, and
// "resolutions" to map strings to strings.
func ParseManifest(data []byte) (*Manifest, error) {
	m, err := parseManifest(data)
	if err != nil {
		return nil, err
	}
	out := &Manifest{
		Dependencies:         m.deps,
		DevDependencies:      m.dev,
		OptionalDependencies: m.optional,
		PeerDependencies:     m.peer,
		lines:                m.lines,
	}
	d := newDoc(data)
	r := d.reader(0, int64(len(data)))
	err = r.object("package.json", func(key string, _ int) error {
		switch key {
		case "name":
			return r.value(key, &out.Name)
		case "workspaces":
			var raw json.RawMessage
			if err := r.value(key, &raw); err != nil {
				return err
			}
			ws, err := workspacePatterns(raw)
			if err != nil {
				return fmt.Errorf("workspaces: %w", err)
			}
			out.Workspaces = ws
			return nil
		case "resolutions":
			return r.object(key, func(pattern string, line int) error {
				var spec string
				if err := r.value(fmt.Sprintf("%s[%q]", key, pattern), &spec); err != nil {
					return err
				}
				out.Resolutions = append(out.Resolutions, Resolution{Pattern: pattern, Spec: spec, Line: line})
				return nil
			})
		default:
			var skip json.RawMessage
			return r.value(key, &skip)
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// workspacePatterns reads the two forms of the "workspaces" field.
func workspacePatterns(raw json.RawMessage) ([]string, error) {
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	var obj struct {
		Packages []string `json:"packages"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("want an array of patterns or an object with a packages array")
	}
	return obj.Packages, nil
}

// Declarations lists the declared dependencies, sorted by name and then
// scope, with their lines. A name in optionalDependencies is only
// optional, even if it is repeated in dependencies, as npm and Yarn do.
func (m *Manifest) Declarations() []Declaration {
	ds := declarations(m.Dependencies, m.OptionalDependencies, m.PeerDependencies, m.DevDependencies, true)
	out := make([]Declaration, len(ds))
	for i, d := range ds {
		out[i] = Declaration{Name: d.name, Spec: d.spec, Scope: d.scope, Line: m.lines[string(d.scope)+"\x00"+d.name]}
	}
	return out
}

// ParseAlias splits an alias specifier "npm:name@spec" into the real
// package name and the spec. ok is false when s is not an alias.
func ParseAlias(s string) (name, spec string, ok bool, err error) { return parseAlias(s) }

// LocalSpec reports whether a dependency specifier points at a directory
// of the project itself ("link:", "workspace:", or a "file:" directory)
// rather than at a third-party package.
func LocalSpec(spec string) bool { return localSpec(spec) }

// TarballPath reports whether a local path names a package tarball.
func TarballPath(p string) bool { return tarballPath(p) }

// WorkspaceMembersFS is like [WorkspaceMembers] for lockfiles that do not
// list every member themselves. It may read other files of fsys, such as
// the package.json in dir, the directory of the lockfile, and returns the
// members relative to dir. It returns nil when they cannot be read.
type WorkspaceMembersFS func(fsys fs.FS, dir string, data []byte) []string

// RegisterWorkspaceLockfileFS is [RegisterWorkspaceLockfile] for a
// lockfile whose members are found with the help of other files.
func RegisterWorkspaceLockfileFS(name string, members WorkspaceMembersFS) {
	if members == nil {
		panic(fmt.Sprintf("npm: invalid workspace lockfile registration %q", name))
	}
	register(name, members)
}
