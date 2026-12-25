// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// Versions of pixi.lock that are read. The format is defined by the code of
// Pixi (https://github.com/conda/rattler, crates/rattler_lock). Version 6
// replaced "kind", "url" and "path" by one key for the kind and location of a
// package. The versions before 4 are of the time before Pixi 0.14.
const (
	minPixiLock = 4
	maxPixiLock = 7
)

type pixiLockFile struct {
	Version      int `yaml:"version"`
	Environments map[string]struct {
		Indexes []string `yaml:"indexes"`
	} `yaml:"environments"`
	Packages []yaml.Node `yaml:"packages"`
}

type pixiPackage struct {
	Kind  string `yaml:"kind"` // conda or pypi, before version 6
	URL   string `yaml:"url"`
	Path  string `yaml:"path"`
	PyPI  string `yaml:"pypi"`
	Conda string `yaml:"conda"`
	// Source is a conda package that is built.
	Source string `yaml:"conda_source"`

	Name         string   `yaml:"name"`
	Version      string   `yaml:"version"`
	SHA256       string   `yaml:"sha256"`
	MD5          string   `yaml:"md5"`
	Index        string   `yaml:"index"`
	RequiresDist []string `yaml:"requires_dist"`
	Editable     bool     `yaml:"editable"`

	line int
}

// decodePixiLock decodes a pixi.lock and returns its packages, and the index
// of the packages when there is only one that is not PyPI.
func decodePixiLock(data []byte) ([]pixiPackage, string, error) {
	var f pixiLockFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, "", err
	}
	if f.Version < minPixiLock || f.Version > maxPixiLock {
		return nil, "", fmt.Errorf("unsupported version %d (supported: %d to %d)", f.Version, minPixiLock, maxPixiLock)
	}
	out := make([]pixiPackage, len(f.Packages))
	for i := range f.Packages {
		pk := &out[i]
		if err := f.Packages[i].Decode(pk); err != nil {
			return nil, "", err
		}
		pk.line = f.Packages[i].Line
		switch pk.Kind {
		case "":
		case "pypi":
			pk.PyPI = pk.URL + pk.Path
		case "conda":
			pk.Conda = pk.URL + pk.Path
		default:
			return nil, "", fmt.Errorf("line %d: unknown kind of package %q", pk.line, pk.Kind)
		}
		switch {
		case pk.PyPI != "" && !validName(pk.Name):
			return nil, "", fmt.Errorf("line %d: invalid name %q", pk.line, pk.Name)
		case pk.PyPI == "" && pk.condaName() == "":
			return nil, "", fmt.Errorf("line %d: neither a package of PyPI nor of conda", pk.line)
		}
	}
	var indexes []string
	for _, name := range sortedKeys(f.Environments) {
		for _, u := range f.Environments[name].Indexes {
			if !isPyPIIndex(u) && !slices.Contains(indexes, u) {
				indexes = append(indexes, u)
			}
		}
	}
	if len(indexes) == 1 {
		return out, indexes[0], nil
	}
	return out, "", nil
}

func isPyPIIndex(u string) bool { return strings.TrimSuffix(u, "/") == "https://pypi.org/simple" }

// condaName returns the name of a conda package, which its file name starts
// with: NAME-VERSION-BUILD.conda.
func (pk *pixiPackage) condaName() string {
	if pk.PyPI != "" {
		return ""
	}
	if pk.Name != "" {
		return pk.Name
	}
	if pk.Source != "" {
		name, _, _ := strings.Cut(pk.Source, "[")
		return path.Base(strings.TrimSpace(name))
	}
	name := pk.Conda[strings.LastIndexAny(pk.Conda, `/\`)+1:]
	for range 2 {
		if i := strings.LastIndexByte(name, '-'); i > 0 {
			name = name[:i]
		}
	}
	return name
}

// source returns the qualifiers and origin of a PyPI package with a known
// version, or a requirement for one that is local or has no version.
func (pk *pixiPackage) source(index string) (map[string]string, domain.Origin, *domain.Requirement) {
	u := pk.PyPI
	if direct, ok := strings.CutPrefix(u, "direct+"); ok {
		u = direct
	}
	kind := domain.RequirementPath
	if strings.Contains(u, "://") {
		kind = sourceKind(u)
	}
	if kind == domain.RequirementPath || pk.Version == "" {
		return nil, domain.Origin{}, &domain.Requirement{Kind: kind, Source: stripCredentials(u), Editable: pk.Editable}
	}
	var o domain.Origin
	switch {
	case pk.SHA256 != "":
		o.Integrity = "sha256:" + pk.SHA256
	case pk.MD5 != "":
		o.Integrity = "md5:" + pk.MD5
	}
	if kind == domain.RequirementVCS {
		o.VCS, o.Resolved = true, u
		return map[string]string{"vcs_url": stripCredentials(u)}, o, nil
	}
	if u != pk.PyPI {
		o.Resolved = u
		return map[string]string{"download_url": stripCredentials(u)}, o, nil
	}
	o.Artifacts = []domain.Artifact{{URL: u, Integrity: o.Integrity}}
	host := "https://files.pythonhosted.org/"
	if pk.Index != "" {
		index = pk.Index
	} else if strings.HasPrefix(u, host) {
		return nil, o, nil
	}
	if isPyPIIndex(index) {
		return nil, o, nil
	}
	if index != "" {
		o.Registry = index
	} else if parsed, err := registryurl.Parse(u); err == nil {
		// Not from PyPI, and the file does not say which index has it.
		index = parsed.Scheme + "://" + parsed.HostPort()
	} else {
		index = stripCredentials(u)
	}
	return map[string]string{"repository_url": stripCredentials(index)}, o, nil
}

// parsePixiLock parses a pixi.lock. The packages of all environments and
// platforms are reported; which environment is for development is not known,
// so they have no scope. Conda packages are one entry, see
// [manifestParser.conda].
func parsePixiLock(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*domain.ParseResult, error) { return nil, fmt.Errorf("%s: %w", p, err) }
	packages, index, err := decodePixiLock(data)
	if err != nil {
		return fail(err)
	}
	direct, err := pixiDirect(fsys, p)
	if err != nil {
		return nil, err
	}
	b := newBuilder(ctx)
	keys := make([]string, len(packages))
	byName := map[string][]string{}
	var conda []string
	for i := range packages {
		pk := &packages[i]
		if pk.PyPI == "" {
			conda = append(conda, pk.condaName())
			continue
		}
		norm, loc := normalizeName(pk.Name), domain.Location{Path: p, Line: pk.line}
		q, o, req := pk.source(index)
		if req != nil {
			req.Name, req.Location = pk.Name, loc
			b.requirement(*req)
			continue
		}
		if keys[i], err = b.addFrom(pk.Name, normalizeVersion(pk.Version), q, domain.ScopeUnknown, domain.RelationshipUnknown, loc, o); err != nil {
			return fail(err)
		}
		byName[norm] = append(byName[norm], keys[i])
		if direct[norm] {
			if err := b.root(keys[i]); err != nil {
				return fail(err)
			}
		}
	}
	for i := range packages {
		if keys[i] == "" {
			continue
		}
		for _, s := range packages[i].RequiresDist {
			r, err := parsePEP508(s)
			if err != nil || strings.Contains(r.Marker, "extra") {
				continue
			}
			for _, to := range byName[normalizeName(r.Name)] {
				if err := b.edge(keys[i], to, domain.ScopeUnknown); err != nil {
					return fail(err)
				}
				if t, ok := b.g.Package(to); ok && to != keys[i] && t.Relationship == domain.RelationshipUnknown {
					t.Relationship = domain.RelationshipTransitive
				}
			}
		}
	}
	slices.Sort(conda)
	if conda = slices.Compact(conda); len(conda) > 0 {
		b.requirement(domain.Requirement{
			Kind: domain.RequirementPath, Source: condaSource("packages", conda), Location: domain.Location{Path: p},
		})
	}
	return b.result()
}

// pixiDirect returns the normalized names of the PyPI packages that the
// manifest next to a pixi.lock declares.
func pixiDirect(fsys fs.FS, p string) (map[string]bool, error) {
	out := map[string]bool{}
	var walk func(t map[string]any)
	walk = func(t map[string]any) {
		for key, v := range t {
			sub, ok := v.(map[string]any)
			if !ok {
				continue
			}
			if key != "pypi-dependencies" {
				walk(sub)
				continue
			}
			for name := range sub {
				out[normalizeName(name)] = true
			}
		}
	}
	for _, name := range []string{pixiTOML, pyproject} {
		data, err := readOptional(fsys, sibling(p, name))
		if err != nil {
			return nil, err
		}
		var t map[string]any
		if _, err := toml.Decode(string(data), &t); err != nil {
			return nil, fmt.Errorf("%s: %w", sibling(p, name), err)
		}
		walk(t)
	}
	proj, err := readPyproject(fsys, p)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for name := range proj.direct {
		out[name] = true
	}
	return out, nil
}

// pixiRecord holds the names in a pixi.lock.
type pixiRecord struct{ pypi, conda map[string]bool }

// readPixiRecord reads the names in the lockfile p. One that is missing or
// cannot be read, which the scan reports on its own, has none.
func readPixiRecord(fsys fs.FS, p string) pixiRecord {
	var rec pixiRecord
	data, err := readFile(fsys, p)
	if err != nil {
		return rec
	}
	packages, _, err := decodePixiLock(data)
	if err != nil {
		return rec
	}
	rec = pixiRecord{map[string]bool{}, map[string]bool{}}
	for i := range packages {
		if pk := &packages[i]; pk.PyPI != "" {
			rec.pypi[normalizeName(pk.Name)] = true
		} else {
			rec.conda[strings.ToLower(pk.condaName())] = true
		}
	}
	return rec
}

// hasConda reports whether the lockfile has all of the conda packages.
func (r pixiRecord) hasConda(names []string) bool {
	return r.conda != nil && !slices.ContainsFunc(names, func(n string) bool { return !r.conda[strings.ToLower(n)] })
}
