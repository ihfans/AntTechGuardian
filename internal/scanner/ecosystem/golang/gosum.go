// SPDX-License-Identifier: AGPL-3.0-or-later

package golang

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// sumEntry is one line of a go.sum file.
type sumEntry struct {
	mod module.Version
	// goModOnly is set for lines that hash only the go.mod file of the
	// module version ("v1.2.3/go.mod"), not its content.
	goModOnly bool
	line      int
}

// parseGoSum parses and validates a go.sum file. Blank lines are allowed,
// as in the go command; every other line must be "path version hash".
func parseGoSum(p string, data []byte) ([]sumEntry, error) {
	var out []sumEntry
	for n, raw := range bytes.Split(data, []byte("\n")) {
		line := n + 1
		fields := strings.Fields(string(raw))
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 {
			return nil, fmt.Errorf("%s:%d: malformed line: want \"module version hash\", got %d fields", p, line, len(fields))
		}
		e := sumEntry{line: line}
		version, goModOnly := strings.CutSuffix(fields[1], "/go.mod")
		e.mod = module.Version{Path: fields[0], Version: version}
		e.goModOnly = goModOnly
		if err := module.Check(e.mod.Path, e.mod.Version); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", p, line, err)
		}
		if err := checkHash(fields[2]); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", p, line, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// checkHash validates a go.sum hash. The "h1" hash (SHA-256, base64) is
// checked strictly; hashes of other algorithms, which the go command does
// not know either, must at least have the form "name:value".
func checkHash(h string) error {
	algo, value, ok := strings.Cut(h, ":")
	if !ok || algo == "" || value == "" {
		return fmt.Errorf("malformed hash %q", h)
	}
	if algo != "h1" {
		return nil
	}
	sum, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(sum) != 32 {
		return fmt.Errorf("malformed h1 hash %q: want a base64 encoded SHA-256 sum", h)
	}
	return nil
}

// parseGoSumFile validates the go.sum file at p. It reports packages only
// for a main module whose go.mod predates module graph pruning; see the
// package documentation.
func parseGoSumFile(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readLimited(fsys, p, MaxManifestSize)
	if err != nil {
		return nil, err
	}
	entries, err := parseGoSum(p, data)
	if err != nil {
		return nil, err
	}
	modPath := siblingPath(p, goModFile)
	modData, err := readLimited(fsys, modPath, MaxManifestSize)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", p, errNoGoMod)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", modPath, err)
	}
	m, err := parseGoMod(modPath, modData)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	g := domain.NewDependencyGraph()
	if m.pruned {
		return &domain.ParseResult{Graph: g}, nil
	}

	// For each module go.mod does not require, keep the highest version
	// whose content is hashed.
	best := make(map[string]sumEntry)
	for _, e := range entries {
		if e.goModOnly || e.mod.Path == m.modulePath || m.exclude[e.mod] || m.requiresPath(e.mod.Path) {
			continue
		}
		if cur, ok := best[e.mod.Path]; !ok || semver.Compare(e.mod.Version, cur.mod.Version) > 0 {
			best[e.mod.Path] = e
		}
	}
	// Modules that a requirement is replaced by are already reported by
	// go.mod.
	replacedBy := make(map[string]bool)
	for _, r := range m.requires {
		if eff, local := m.effective(r.mod); !local {
			replacedBy[eff.Path] = true
		}
	}
	paths := make([]string, 0, len(best))
	for path := range best {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		e := best[path]
		eff, local := m.effective(e.mod)
		if local || replacedBy[eff.Path] {
			continue
		}
		pkg, err := newPackage(eff.Path, eff.Version, domain.ScopeUnknown, domain.RelationshipTransitive,
			domain.Location{Path: p, Line: e.line})
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", p, e.line, err)
		}
		if _, err := g.AddPackage(pkg); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", p, e.line, err)
		}
	}
	return &domain.ParseResult{Graph: g}, nil
}
