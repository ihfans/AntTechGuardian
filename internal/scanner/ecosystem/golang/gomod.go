// SPDX-License-Identifier: AGPL-3.0-or-later

package golang

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	goversion "github.com/ihfans/AntTechGuardian/internal/version/golang"
)

// prunedGoVersion is the go directive version from which go.mod lists the
// complete build list of the main module (module graph pruning).
const prunedGoVersion = "v1.17.0"

// legacyGoVersion is the version the go command assumes for a main module
// whose go.mod has no go directive.
const legacyGoVersion = "v1.16.0"

// requirement is one module required by go.mod after deduplication.
type requirement struct {
	mod      module.Version
	indirect bool
	line     int
}

// goMod is the part of a parsed go.mod that determines the build list.
type goMod struct {
	// modulePath is the path of the main module.
	modulePath string
	// goVersion is the go directive as a semantic version, or
	// legacyGoVersion when the directive is missing.
	goVersion string
	// pruned reports whether module graph pruning is in effect, that is
	// whether go.mod lists the complete build list.
	pruned bool
	// requires holds one entry per module path, sorted by path.
	requires []requirement
	// replace maps a replaced module (with an empty version for a
	// replacement of every version) to its replacement. A replacement
	// with an empty version is a local directory.
	replace map[module.Version]module.Version
	// exclude holds the excluded module versions.
	exclude map[module.Version]bool
}

// parseGoMod parses and validates the go.mod file p with content data.
func parseGoMod(p string, data []byte) (*goMod, error) {
	// modfile.Parse is strict: with a nil fixer it rejects non-canonical
	// versions, which the go command would have to resolve over the
	// network.
	f, err := modfile.Parse(p, data, nil)
	if err != nil {
		return nil, err
	}
	if f.Module == nil || f.Module.Mod.Path == "" {
		return nil, fmt.Errorf("%s: no module directive", p)
	}
	m := &goMod{
		modulePath: f.Module.Mod.Path,
		goVersion:  legacyGoVersion,
		replace:    make(map[module.Version]module.Version, len(f.Replace)),
		exclude:    make(map[module.Version]bool, len(f.Exclude)),
	}
	if f.Go != nil {
		v, err := goversion.ToolchainToSemver("go" + f.Go.Version)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: go directive: %w", p, f.Go.Syntax.Start.Line, err)
		}
		m.goVersion = v
	}
	m.pruned = semver.Compare(m.goVersion, prunedGoVersion) >= 0

	for _, r := range f.Replace {
		if err := checkReplaceVersions(r, rawTokens(data, r.Syntax)); err != nil {
			return nil, fmt.Errorf("%s:%d: replace: %w", p, r.Syntax.Start.Line, err)
		}
		if r.New.Version != "" {
			if err := checkModule(r.New.Path, r.New.Version); err != nil {
				return nil, fmt.Errorf("%s:%d: replace: %w", p, r.Syntax.Start.Line, err)
			}
		}
		if prev, dup := m.replace[r.Old]; dup && prev != r.New {
			return nil, fmt.Errorf("%s:%d: conflicting replacements for %s: %s and %s",
				p, r.Syntax.Start.Line, formatMod(r.Old), formatMod(prev), formatMod(r.New))
		}
		m.replace[r.Old] = r.New
	}
	for _, e := range f.Exclude {
		m.exclude[e.Mod] = true
	}

	byPath := make(map[string]int, len(f.Require))
	for _, r := range f.Require {
		line := r.Syntax.Start.Line
		if err := checkModule(r.Mod.Path, r.Mod.Version); err != nil {
			return nil, fmt.Errorf("%s:%d: require: %w", p, line, err)
		}
		if raw := lastToken(rawTokens(data, r.Syntax)); raw != r.Mod.Version {
			return nil, fmt.Errorf("%s:%d: require %s %s: %w", p, line, r.Mod.Path, raw, errQuery)
		}
		if r.Mod.Path == m.modulePath {
			return nil, fmt.Errorf("%s:%d: the module %s requires itself", p, line, m.modulePath)
		}
		if m.exclude[r.Mod] {
			return nil, fmt.Errorf("%s:%d: %s is required but excluded; the go command would select another version, which cannot be determined offline",
				p, line, formatMod(r.Mod))
		}
		req := requirement{mod: r.Mod, indirect: r.Indirect, line: line}
		i, seen := byPath[r.Mod.Path]
		if !seen {
			byPath[r.Mod.Path] = len(m.requires)
			m.requires = append(m.requires, req)
			continue
		}
		// Minimal version selection picks the highest of several
		// requirements; the module is direct if any of them is.
		prev := m.requires[i]
		if semver.Compare(req.mod.Version, prev.mod.Version) > 0 {
			prev.mod, prev.line = req.mod, req.line
		}
		prev.indirect = prev.indirect && req.indirect
		m.requires[i] = prev
	}
	slices.SortFunc(m.requires, func(a, b requirement) int { return strings.Compare(a.mod.Path, b.mod.Path) })
	return m, nil
}

// effective returns the module version that is built for mod after the
// replace directives, and whether it is a local directory.
func (m *goMod) effective(mod module.Version) (module.Version, bool) {
	r, ok := m.replace[mod]
	if !ok {
		r, ok = m.replace[module.Version{Path: mod.Path}]
	}
	if !ok {
		return mod, false
	}
	return r, r.Version == ""
}

// requiresPath reports whether go.mod requires the module path p.
func (m *goMod) requiresPath(p string) bool {
	_, found := slices.BinarySearchFunc(m.requires, p, func(r requirement, p string) int {
		return strings.Compare(r.mod.Path, p)
	})
	return found
}

// parseGoModFile parses the go.mod file at p into a dependency graph.
func parseGoModFile(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readLimited(fsys, p, MaxManifestSize)
	if err != nil {
		return nil, err
	}
	m, err := parseGoMod(p, data)
	if err != nil {
		return nil, err
	}
	if !m.pruned && len(m.requires) > 0 {
		sum := siblingPath(p, goSumFile)
		ok, err := exists(fsys, sum)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", sum, err)
		}
		if !ok {
			return nil, fmt.Errorf("%s: declares go %s, before module graph pruning (go 1.17), so it does not list the dependencies of its dependencies, and there is no go.sum to take them from; run \"go mod tidy -go=1.17\" or add go.sum",
				p, strings.TrimPrefix(m.goVersion, "v"))
		}
	}
	g := domain.NewDependencyGraph()
	for _, r := range m.requires {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		eff, local := m.effective(r.mod)
		if local {
			continue
		}
		rel := domain.RelationshipDirect
		if r.indirect {
			rel = domain.RelationshipTransitive
		}
		pkg, err := newPackage(eff.Path, eff.Version, domain.ScopeUnknown, rel, domain.Location{Path: p, Line: r.line})
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", p, r.line, err)
		}
		key, err := g.AddPackage(pkg)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", p, r.line, err)
		}
		if !r.indirect {
			if err := g.AddRoot(key); err != nil {
				return nil, err
			}
		}
	}
	return &domain.ParseResult{Graph: g}, nil
}

// errQuery is returned for a version in go.mod that is not a canonical
// module version. modfile.Parse completes "v1.2" to "v1.2.0", but the go
// command treats such a version as a query ("latest v1.2.x") that needs
// the module proxy to resolve, so taking it literally would be a guess.
var errQuery = errors.New("not a canonical module version; the go command resolves it as a query, which needs the network")

// checkModule validates a module path and version, including the rule
// that "+incompatible" needs major version 2 or higher.
func checkModule(path, version string) error {
	if err := module.Check(path, version); err != nil {
		return err
	}
	if canon, err := goversion.Canonical(version); err != nil || canon != version {
		return fmt.Errorf("%s: invalid version %q", path, version)
	}
	return nil
}

// rawTokens returns the tokens of a go.mod line as written in the source.
// modfile.Parse rewrites completed versions in its own tokens, so the
// source text is split instead; module paths and versions never contain
// spaces.
func rawTokens(data []byte, l *modfile.Line) []string {
	if l == nil || l.Start.Byte < 0 || l.End.Byte > len(data) || l.Start.Byte > l.End.Byte {
		return nil
	}
	fields := strings.Fields(string(data[l.Start.Byte:l.End.Byte]))
	for i, f := range fields {
		if u, err := strconv.Unquote(f); err == nil {
			fields[i] = u
		}
	}
	return fields
}

// lastToken returns the last token, which for require and replace lines
// is a version.
func lastToken(toks []string) string {
	if len(toks) == 0 {
		return ""
	}
	return toks[len(toks)-1]
}

// checkReplaceVersions rejects a replace directive whose versions modfile
// had to complete, see errQuery. toks are the raw tokens of the line.
func checkReplaceVersions(r *modfile.Replace, toks []string) error {
	if len(toks) > 0 && toks[0] == "replace" {
		toks = toks[1:]
	}
	arrow := slices.Index(toks, "=>")
	if arrow < 0 {
		return nil
	}
	if arrow == 2 && toks[1] != r.Old.Version {
		return fmt.Errorf("%s %s: %w", r.Old.Path, toks[1], errQuery)
	}
	if len(toks) == arrow+3 && toks[arrow+2] != r.New.Version {
		return fmt.Errorf("%s %s: %w", r.New.Path, toks[arrow+2], errQuery)
	}
	return nil
}

func formatMod(m module.Version) string {
	if m.Version == "" {
		return m.Path
	}
	return m.Path + "@" + m.Version
}

// errNoGoMod is returned for a go.sum without a go.mod next to it.
var errNoGoMod = errors.New("no go.mod in the same directory, so the build list cannot be determined")
