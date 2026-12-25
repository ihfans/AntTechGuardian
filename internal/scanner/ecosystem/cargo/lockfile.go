// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/cargo"
)

// maxLockPackages bounds the number of packages in one lockfile.
const maxLockPackages = 1 << 20

type lockPackage struct {
	Name         string   `toml:"name"`
	Version      string   `toml:"version"`
	Source       string   `toml:"source"`
	Checksum     string   `toml:"checksum"`
	Dependencies []string `toml:"dependencies"`
	Replace      string   `toml:"replace"`
}

type lockFile struct {
	Version  *int              `toml:"version"`
	Package  []lockPackage     `toml:"package"`
	Root     *lockPackage      `toml:"root"`
	Metadata map[string]string `toml:"metadata"`
	Patch    struct {
		Unused []lockPackage `toml:"unused"`
	} `toml:"patch"`
}

// lockNode is one decoded lockfile package.
type lockNode struct {
	pkg    lockPackage
	src    source
	line   int
	key    string // graph key; empty for local crates and replaced packages
	target int    // index of the replacement, or -1
	deps   []int
}

func (n *lockNode) local() bool { return n.src.kind == sourcePath }

var checksumRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// parseLockfile parses a Cargo.lock.
func parseLockfile(ctx context.Context, fsys fs.FS, file string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, file)
	if err != nil {
		return nil, err
	}
	var f lockFile
	md, err := toml.Decode(string(data), &f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		return nil, fmt.Errorf("%s: unknown key %q", file, und[0].String())
	}
	nodes, err := decodeNodes(file, data, &f)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w, err := loadWorkspace(ctx, fsys, path.Dir(file))
	if err != nil {
		return nil, err
	}

	b := newBuilder(ctx)
	hasLocal := slices.ContainsFunc(nodes, (*lockNode).local)
	rel := domain.RelationshipUnknown
	if hasLocal {
		rel = domain.RelationshipTransitive
	}
	for _, n := range nodes {
		if n.local() || n.target >= 0 {
			continue
		}
		integrity := ""
		if n.pkg.Checksum != "" {
			integrity = "sha256:" + n.pkg.Checksum
		}
		key, err := b.add(n.pkg.Name, n.pkg.Version, n.src.qualifiers(), domain.ScopeUnknown, rel,
			domain.Location{Path: file, Line: n.line}, n.src.raw, integrity)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		n.key = key
	}
	for _, n := range nodes {
		if n.key == "" {
			continue
		}
		for _, d := range n.deps {
			if t := nodes[d]; t.key != "" && t.key != n.key {
				if err := b.edge(n.key, t.key); err != nil {
					return nil, err
				}
			}
		}
	}

	// Direct dependencies: the crates local crates depend on. Walk from
	// the workspace members through local crates, which are first-party
	// code, keeping the weakest scope along the way.
	scopes := map[string]domain.Scope{}
	best := map[int]domain.Scope{}
	var visit func(i int, scope domain.Scope) error
	visit = func(i int, scope domain.Scope) error {
		if err := b.tick(); err != nil {
			return err
		}
		if cur, ok := best[i]; ok && bestScope(cur, scope) == cur {
			return nil
		}
		best[i] = scope
		n := nodes[i]
		m := w.find(n.pkg.Name, n.pkg.Version)
		for _, d := range n.deps {
			t := nodes[d]
			es := domain.ScopeUnknown
			if m != nil {
				es = m.declScope(t.pkg.Name)
			}
			s := weakestScope(scope, es)
			if t.local() {
				if err := visit(d, s); err != nil {
					return err
				}
				continue
			}
			if t.key == "" {
				continue
			}
			if err := b.root(t.key); err != nil {
				return err
			}
			if cur, ok := scopes[t.key]; ok {
				s = bestScope(cur, s)
			}
			scopes[t.key] = s
		}
		return nil
	}
	if w != nil {
		for i, n := range nodes {
			if m := w.find(n.pkg.Name, n.pkg.Version); n.local() && m != nil && m.member {
				if err := visit(i, domain.ScopeProd); err != nil {
					return nil, fmt.Errorf("%s: %w", file, err)
				}
			}
		}
	}
	for i, n := range nodes {
		if _, done := best[i]; n.local() && !done {
			if err := visit(i, domain.ScopeUnknown); err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
		}
	}
	// The scanner derives the scope of transitive packages from the
	// scopes of the roots.
	for _, k := range sortedKeys(scopes) {
		b.setScope(k, scopes[k])
	}

	// Local crates outside the lockfile's directory are path
	// requirements, like path dependencies of other formats.
	if w != nil {
		for _, n := range nodes {
			if !n.local() {
				continue
			}
			if m := w.find(n.pkg.Name, n.pkg.Version); m != nil && m.member {
				continue
			}
			b.requirement(domain.Requirement{
				Name: n.pkg.Name, Kind: domain.RequirementPath, Source: w.declared[n.pkg.Name],
				Location: domain.Location{Path: file, Line: n.line},
			})
		}
		// The lockfile has the versions, but the scope of these
		// dependencies, and any local crate they name, stay unknown.
		for _, m := range w.all {
			for _, d := range m.decls {
				if d.workspace {
					b.requirement(domain.Requirement{
						Name: d.key, Kind: domain.RequirementPath, Source: "workspace = true",
						Scope: d.scope(), Location: domain.Location{Path: m.file},
					})
				}
			}
		}
	}
	return b.result()
}

// decodeNodes validates the decoded lockfile, works out its encoding
// version and resolves every dependency reference.
func decodeNodes(file string, data []byte, f *lockFile) ([]*lockNode, error) {
	var pkgs []lockPackage
	var lines []int
	if f.Root != nil {
		pkgs = append(pkgs, *f.Root)
		lines = append(lines, firstLine(headerLines(data, "[root]")))
	}
	pkgs = append(pkgs, f.Package...)
	pl := headerLines(data, "[[package]]")
	if len(pl) != len(f.Package) {
		pl = make([]int, len(f.Package))
	}
	lines = append(lines, pl...)
	if len(pkgs) > maxLockPackages {
		return nil, fmt.Errorf("%s: more than %d packages", file, maxLockPackages)
	}

	pkgChecksums := slices.ContainsFunc(pkgs, func(p lockPackage) bool { return p.Checksum != "" })
	switch {
	case f.Version != nil && (*f.Version == 3 || *f.Version == 4):
		if f.Root != nil || len(f.Metadata) > 0 {
			return nil, fmt.Errorf("%s: lockfile version %d cannot have [root] or [metadata]", file, *f.Version)
		}
	case f.Version != nil:
		return nil, fmt.Errorf("%s: unsupported lockfile version %d (supported: 1, 2, 3, 4)", file, *f.Version)
	case pkgChecksums && (len(f.Metadata) > 0 || f.Root != nil):
		// Version 2 keeps checksums in the packages, version 1 in
		// [metadata]; a file with both is neither.
		return nil, fmt.Errorf("%s: lockfile mixes version 1 and version 2 encodings", file)
	}

	nodes := make([]*lockNode, len(pkgs))
	type id struct{ name, version, source string }
	seen := map[id]int{}
	byName := map[string][]int{}
	for i, p := range pkgs {
		if !validName(p.Name) {
			return nil, fmt.Errorf("%s: package %d has an invalid name %q", file, i+1, p.Name)
		}
		if _, err := cargo.ParseVersion(p.Version); err != nil {
			return nil, fmt.Errorf("%s: package %s has an invalid version %q", file, p.Name, p.Version)
		}
		src, err := parseSource(p.Source)
		if err != nil {
			return nil, fmt.Errorf("%s: package %s %s: %w", file, p.Name, p.Version, err)
		}
		if p.Checksum != "" {
			if !checksumRe.MatchString(p.Checksum) {
				return nil, fmt.Errorf("%s: package %s %s has an invalid checksum %q", file, p.Name, p.Version, p.Checksum)
			}
			if src.kind != sourceRegistry {
				return nil, fmt.Errorf("%s: package %s %s has a checksum but is not from a registry", file, p.Name, p.Version)
			}
		}
		k := id{p.Name, p.Version, p.Source}
		if _, dup := seen[k]; dup {
			return nil, fmt.Errorf("%s: package %s %s is listed twice", file, p.Name, p.Version)
		}
		seen[k] = i
		nodes[i] = &lockNode{pkg: p, src: src, line: lines[i], target: -1}
		byName[p.Name] = append(byName[p.Name], i)
	}

	resolve := func(ref string) (int, error) {
		name, version, src, err := parseRef(ref)
		if err != nil {
			return 0, err
		}
		cands := byName[name]
		if len(cands) == 0 {
			return 0, fmt.Errorf("dependency %q is not in the lockfile", ref)
		}
		if version != "" {
			cands = slices.DeleteFunc(slices.Clone(cands), func(c int) bool { return nodes[c].pkg.Version != version })
		} else {
			versions := map[string]bool{}
			for _, c := range cands {
				versions[nodes[c].pkg.Version] = true
			}
			if len(versions) > 1 {
				return 0, fmt.Errorf("dependency %q is ambiguous: the lockfile has %d versions of %s", ref, len(versions), name)
			}
		}
		if src != "" {
			cands = slices.DeleteFunc(slices.Clone(cands), func(c int) bool { return nodes[c].pkg.Source != src })
		} else if local := slices.DeleteFunc(slices.Clone(cands), func(c int) bool { return !nodes[c].local() }); len(local) > 0 {
			// Local crates never have a source in references, so a
			// reference without one means the local crate if there is
			// one, as in Cargo.
			cands = local
		}
		switch len(cands) {
		case 0:
			return 0, fmt.Errorf("dependency %q is not in the lockfile", ref)
		case 1:
			return cands[0], nil
		}
		return 0, fmt.Errorf("dependency %q is ambiguous: it matches %d packages", ref, len(cands))
	}

	for _, n := range nodes {
		if n.pkg.Replace != "" {
			t, err := resolve(n.pkg.Replace)
			if err != nil {
				return nil, fmt.Errorf("%s: package %s %s: replace: %w", file, n.pkg.Name, n.pkg.Version, err)
			}
			n.target = t
		}
	}
	for _, n := range nodes {
		if n.target >= 0 && nodes[n.target].target >= 0 {
			return nil, fmt.Errorf("%s: package %s %s is replaced by a package that is replaced too", file, n.pkg.Name, n.pkg.Version)
		}
	}
	for _, n := range nodes {
		added := map[int]bool{}
		for _, ref := range n.pkg.Dependencies {
			t, err := resolve(ref)
			if err != nil {
				return nil, fmt.Errorf("%s: package %s %s: %w", file, n.pkg.Name, n.pkg.Version, err)
			}
			if r := nodes[t].target; r >= 0 {
				t = r
			}
			if !added[t] {
				added[t] = true
				n.deps = append(n.deps, t)
			}
		}
	}

	// Version 1 checksums.
	for _, key := range sortedKeys(f.Metadata) {
		ref, ok := strings.CutPrefix(key, "checksum ")
		if !ok {
			return nil, fmt.Errorf("%s: unknown metadata key %q", file, key)
		}
		name, version, src, err := parseRef(ref)
		if err != nil || version == "" || src == "" {
			return nil, fmt.Errorf("%s: invalid metadata key %q", file, key)
		}
		i, ok := seen[id{name, version, src}]
		if !ok {
			return nil, fmt.Errorf("%s: checksum for %s %s, which is not in the lockfile", file, name, version)
		}
		sum := f.Metadata[key]
		if sum == "<none>" {
			continue
		}
		if !checksumRe.MatchString(sum) {
			return nil, fmt.Errorf("%s: invalid checksum %q for %s %s", file, sum, name, version)
		}
		if nodes[i].src.kind != sourceRegistry {
			return nil, fmt.Errorf("%s: checksum for %s %s, which is not from a registry", file, name, version)
		}
		nodes[i].pkg.Checksum = sum
	}

	// Unused patches are not part of the dependency graph, but they
	// must still be well formed.
	for _, p := range f.Patch.Unused {
		if !validName(p.Name) {
			return nil, fmt.Errorf("%s: unused patch has an invalid name %q", file, p.Name)
		}
	}
	return nodes, nil
}

// parseRef splits a dependency reference: "name", "name version" or
// "name version (source)".
func parseRef(ref string) (name, version, src string, err error) {
	parts := strings.SplitN(ref, " ", 3)
	name = parts[0]
	if !validName(name) {
		return "", "", "", fmt.Errorf("invalid dependency reference %q", ref)
	}
	if len(parts) > 1 {
		version = parts[1]
		if _, err := cargo.ParseVersion(version); err != nil {
			return "", "", "", fmt.Errorf("invalid dependency reference %q", ref)
		}
	}
	if len(parts) > 2 {
		s, ok := strings.CutPrefix(parts[2], "(")
		if ok {
			s, ok = strings.CutSuffix(s, ")")
		}
		if !ok || s == "" {
			return "", "", "", fmt.Errorf("invalid dependency reference %q", ref)
		}
		src = s
	}
	return name, version, src, nil
}

func firstLine(lines []int) int {
	if len(lines) == 1 {
		return lines[0]
	}
	return 0
}
