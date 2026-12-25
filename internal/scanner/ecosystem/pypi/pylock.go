// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// pylockVersion is the only version of the format so far
// (https://packaging.python.org/en/latest/specifications/pylock-toml/). A
// later one can hold packages in places this parser does not know.
const pylockVersion = "1.0"

type pylockFile struct {
	LockVersion string          `toml:"lock-version"`
	CreatedBy   string          `toml:"created-by"`
	Packages    []pylockPackage `toml:"packages"`
}

type pylockPackage struct {
	Name         string           `toml:"name"`
	Version      string           `toml:"version"`
	Marker       string           `toml:"marker"`
	Index        string           `toml:"index"`
	Dependencies []pylockDep      `toml:"dependencies"`
	VCS          *pylockVCS       `toml:"vcs"`
	Directory    *pylockDir       `toml:"directory"`
	Archive      *pylockArtifact  `toml:"archive"`
	Sdist        *pylockArtifact  `toml:"sdist"`
	Wheels       []pylockArtifact `toml:"wheels"`
}

type pylockDep struct {
	Name    string `toml:"name"`
	Version string `toml:"version"`
}

type pylockVCS struct {
	Type   string `toml:"type"`
	URL    string `toml:"url"`
	Path   string `toml:"path"`
	Commit string `toml:"commit-id"`
}

type pylockDir struct {
	Path     string `toml:"path"`
	Editable bool   `toml:"editable"`
}

type pylockArtifact struct {
	Name   string            `toml:"name"`
	URL    string            `toml:"url"`
	Path   string            `toml:"path"`
	Hashes map[string]string `toml:"hashes"`
}

// integrity returns one of the hashes as "algorithm:digest", if possible the
// recommended SHA-256.
func (a *pylockArtifact) integrity() string {
	algos := sortedKeys(a.Hashes)
	if len(algos) == 0 {
		return ""
	}
	algo := algos[0]
	if a.Hashes["sha256"] != "" {
		algo = "sha256"
	}
	return algo + ":" + a.Hashes[algo]
}

// vcsTypes are the registered version control systems.
var vcsTypes = []string{"git", "hg", "bzr", "svn"}

// files returns the release files of a package.
func (pk *pylockPackage) files() []pylockArtifact {
	out := slices.Clone(pk.Wheels)
	for _, a := range []*pylockArtifact{pk.Archive, pk.Sdist} {
		if a != nil {
			out = append(out, *a)
		}
	}
	return out
}

// check applies the rules an installer applies to the source of a package.
func (pk *pylockPackage) check() error {
	n := 0
	for _, set := range []bool{pk.VCS != nil, pk.Directory != nil, pk.Archive != nil, pk.Sdist != nil || len(pk.Wheels) > 0} {
		if set {
			n++
		}
	}
	switch {
	case !validName(pk.Name):
		return fmt.Errorf("invalid name %q", pk.Name)
	case n == 0:
		return errors.New("no source: vcs, directory, archive, sdist or wheels")
	case n > 1:
		return errors.New("more than one kind of source")
	case pk.VCS != nil && (pk.VCS.URL == "" && pk.VCS.Path == "" || pk.VCS.Commit == ""):
		return errors.New("vcs needs a url or path, and a commit-id")
	case pk.VCS != nil && !slices.Contains(vcsTypes, pk.VCS.Type):
		return fmt.Errorf("unknown vcs type %q", pk.VCS.Type)
	case pk.Directory != nil && pk.Directory.Path == "":
		return errors.New("directory needs a path")
	}
	for _, f := range pk.files() {
		if f.URL == "" && f.Path == "" {
			return errors.New("a file needs a url or path")
		}
	}
	return nil
}

// decodePylock decodes and checks a pylock.toml.
func decodePylock(data []byte) (*pylockFile, error) {
	var f pylockFile
	md, err := toml.Decode(string(data), &f)
	switch {
	case err != nil:
		return nil, err
	case f.LockVersion != pylockVersion:
		return nil, fmt.Errorf("unsupported lock-version %q (supported: %s)", f.LockVersion, pylockVersion)
	case !md.IsDefined("packages") || f.CreatedBy == "":
		return nil, errors.New("the required keys packages and created-by are missing")
	}
	for i := range f.Packages {
		if err := f.Packages[i].check(); err != nil {
			return nil, fmt.Errorf("package %d (%q): %w", i+1, f.Packages[i].Name, err)
		}
	}
	return &f, nil
}

// parsePylock parses a standard lockfile (pylock.toml, pylock.NAME.toml).
// It does not say what it was made from. Names that the pyproject.toml next
// to it declares are direct dependencies, and packages that others in the
// file depend on are transitive; of the rest it is not known. Markers can
// select extras and dependency groups; they are not evaluated, so the scope
// is only known for declared names.
func parsePylock(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*domain.ParseResult, error) { return nil, fmt.Errorf("%s: %w", p, err) }
	f, err := decodePylock(data)
	if err != nil {
		return fail(err)
	}
	proj, err := readPyproject(fsys, p)
	if err != nil {
		return nil, err
	}
	b := newBuilder(ctx)
	lines := headerLines(data, "[[packages]]")
	keys := make([]string, len(f.Packages))
	byName := map[string][]int{}
	for i := range f.Packages {
		pk := &f.Packages[i]
		norm := normalizeName(pk.Name)
		loc := domain.Location{Path: p, Line: lineAt(lines, len(f.Packages), i)}
		q, o, req := pk.source()
		if req != nil {
			req.Name, req.Marker, req.Scope, req.Location = pk.Name, pk.Marker, proj.direct[norm], loc
			b.requirement(*req)
			continue
		}
		if keys[i], err = b.addFrom(pk.Name, normalizeVersion(pk.Version), q, proj.direct[norm], domain.RelationshipUnknown, loc, o); err != nil {
			return fail(err)
		}
		byName[norm] = append(byName[norm], i)
		if _, ok := proj.direct[norm]; ok {
			if err := b.root(keys[i]); err != nil {
				return fail(err)
			}
		}
	}
	for i := range f.Packages {
		for _, d := range f.Packages[i].Dependencies {
			for _, t := range byName[normalizeName(d.Name)] {
				if keys[i] == "" || d.Version != "" && normalizeVersion(d.Version) != normalizeVersion(f.Packages[t].Version) {
					continue
				}
				if err := b.edge(keys[i], keys[t], domain.ScopeUnknown); err != nil {
					return fail(err)
				}
				if to, ok := b.g.Package(keys[t]); ok && t != i && to.Relationship == domain.RelationshipUnknown {
					to.Relationship = domain.RelationshipTransitive
				}
			}
		}
	}
	return b.result()
}

// source returns the qualifiers and origin of a package with a known
// version, or a requirement for one that is local or has no version.
func (pk *pylockPackage) source() (map[string]string, domain.Origin, *domain.Requirement) {
	o := domain.Origin{Registry: pk.Index}
	local := func(path string, editable bool) *domain.Requirement {
		return &domain.Requirement{Kind: domain.RequirementPath, Source: stripCredentials(path), Editable: editable}
	}
	switch {
	case pk.Directory != nil:
		return nil, o, local(pk.Directory.Path, pk.Directory.Editable)
	case pk.VCS != nil && pk.VCS.URL == "":
		return nil, o, local(pk.VCS.Path, false)
	case pk.VCS != nil:
		scheme := pk.VCS.Type + "+"
		raw := strings.TrimPrefix(pk.VCS.URL, scheme)
		u := scheme + stripCredentials(raw) + "@" + pk.VCS.Commit
		if pk.Version == "" {
			return nil, o, &domain.Requirement{Kind: domain.RequirementVCS, Source: u}
		}
		o.VCS, o.Resolved = true, scheme+raw+"#"+pk.VCS.Commit
		return map[string]string{"vcs_url": u}, o, nil
	case pk.Archive != nil && pk.Archive.URL == "":
		return nil, o, local(pk.Archive.Path, false)
	}
	hashes, complete := []string(nil), true
	for _, f := range pk.files() {
		name := f.Name
		if name == "" {
			name = f.Path
		}
		h := f.integrity()
		o.Artifacts = append(o.Artifacts, domain.Artifact{URL: f.URL, File: name, Integrity: h})
		hashes, complete = append(hashes, h), complete && h != ""
	}
	if complete {
		o.Integrity = strings.Join(hashes, " ")
	}
	if pk.Archive != nil {
		if pk.Version == "" {
			return nil, o, &domain.Requirement{Kind: domain.RequirementURL, Source: stripCredentials(pk.Archive.URL), Hashes: strings.Fields(o.Integrity)}
		}
		o.Resolved = pk.Archive.URL
		return map[string]string{"download_url": stripCredentials(pk.Archive.URL)}, o, nil
	}
	if pk.Version == "" {
		return nil, o, &domain.Requirement{Kind: domain.RequirementRegistry}
	}
	if pk.Index == "" || strings.TrimSuffix(pk.Index, "/") == "https://pypi.org/simple" {
		return nil, o, nil
	}
	return map[string]string{"repository_url": stripCredentials(pk.Index)}, o, nil
}
