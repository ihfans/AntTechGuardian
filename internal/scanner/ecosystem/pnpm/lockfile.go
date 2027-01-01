// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// format is a lockfile format generation.
type format int

const (
	// v5 is lockfileVersion 5.4 (pnpm 7): dependency paths look like
	// "/name/1.0.0_peer@2.0.0".
	v5 format = iota + 1
	// v6 is lockfileVersion 6.0 (pnpm 8): "/name@1.0.0(peer@2.0.0)".
	v6
	// v9 is lockfileVersion 9.0 (pnpm 9 and later): "name@1.0.0", with
	// package metadata in "packages" and the dependency graph in
	// "snapshots".
	v9
)

// formats maps the supported lockfileVersion values to their format.
var formats = map[string]format{"5.4": v5, "6.0": v6, "9.0": v9}

// supportedVersions lists the supported versions for error messages.
const supportedVersions = "5.4, 6.0, 9.0"

// dependency groups of importers and packages and the scope they give.
var importerGroups = map[string]domain.Scope{
	"dependencies":         domain.ScopeProd,
	"devDependencies":      domain.ScopeDev,
	"optionalDependencies": domain.ScopeOptional,
	// The environment document of recent pnpm versions records the
	// configuration dependencies and the package manager itself. They are
	// installed for the build, not shipped.
	"configDependencies":         domain.ScopeDev,
	"packageManagerDependencies": domain.ScopeDev,
}

// importerMeta lists the other fields an importer may have; they hold no
// dependencies.
var importerMeta = map[string]bool{"specifiers": true, "dependenciesMeta": true, "publishDirectory": true}

// dep is one dependency reference of an importer or a package: the
// declared name and the lockfile reference it is locked to.
type dep struct {
	name, ref string
	scope     domain.Scope
	line      int
}

// importer is one project of the lockfile: the root (".") or a workspace
// member. Importers are first-party code.
type importer struct {
	path string
	line int
	deps []dep
}

// resolution says where a package is fetched from.
type resolution struct {
	integrity, tarball, typ, directory, repo, commit, subpath string
	variations                                                *variations
}

// meta is the metadata of one package: a "packages" entry.
type meta struct {
	key           string
	line          int
	name, version string // the explicit "name" and "version" fields
	res           resolution
	peers         map[string]bool
}

// node is one dependency path: one package with one set of resolved peer
// dependencies. Several nodes can share a package (name and version).
type node struct {
	depPath  string
	line     int
	meta     *meta
	dev      *bool // nil when the lockfile does not say (or format v9)
	optional bool
	deps     []dep
}

// document is one parsed lockfile document.
type document struct {
	format    format
	importers []*importer
	nodes     map[string]*node
}

// parseLockfile parses a pnpm-lock.yaml into a dependency graph and the
// dependencies that are not packages of the graph.
func parseLockfile(ctx context.Context, fsys fs.FS, file string, data []byte) (*domain.DependencyGraph, []domain.Requirement, error) {
	docs, err := loadDocuments(data)
	if err != nil {
		return nil, nil, err
	}
	g := domain.NewDependencyGraph()
	var reqs []domain.Requirement
	for _, root := range docs {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		d, err := parseDocument(ctx, root)
		if err != nil {
			return nil, nil, err
		}
		b := &builder{file: file, fsys: fsys, doc: d, g: g}
		if err := b.build(ctx); err != nil {
			return nil, nil, err
		}
		reqs = append(reqs, b.runtimeRequirements()...)
	}
	return g, reqs, nil
}

// parseDocument reads one lockfile document.
func parseDocument(ctx context.Context, root *yaml.Node) (*document, error) {
	var (
		version          string
		hasVersion       bool
		importers        *yaml.Node
		packages         *yaml.Node
		snapshots        *yaml.Node
		topGroups        = map[string]*yaml.Node{}
		topLine, topSpec int
	)
	err := eachPair(root, "lockfile", func(key string, line int, v *yaml.Node) error {
		var err error
		switch key {
		case "lockfileVersion":
			hasVersion = true
			version, err = scalar(v, key)
		case "importers":
			importers = v
		case "packages":
			packages = v
		case "snapshots":
			snapshots = v
		case "specifiers":
			topSpec = line
		default:
			if _, ok := importerGroups[key]; ok {
				topGroups[key] = v
				if topLine == 0 {
					topLine = line
				}
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if !hasVersion {
		return nil, errors.New("lockfile has no lockfileVersion")
	}
	f, ok := formats[version]
	if !ok {
		return nil, fmt.Errorf("lockfileVersion %q is not supported (supported: %s)", version, supportedVersions)
	}
	d := &document{format: f, nodes: make(map[string]*node)}

	single := len(topGroups) > 0 || topSpec > 0
	switch {
	case importers != nil && single:
		return nil, errors.New("lockfile has both importers and top-level dependencies")
	case importers != nil:
		err = eachPair(importers, "importers", func(key string, line int, v *yaml.Node) error {
			if err := checkImporterPath(key); err != nil {
				return fmt.Errorf("line %d: %w", line, err)
			}
			imp, err := d.parseImporter(key, line, v)
			if err != nil {
				return err
			}
			d.importers = append(d.importers, imp)
			return nil
		})
	case single && f == v9:
		return nil, errors.New("lockfile version 9 has top-level dependencies instead of importers")
	case single:
		// A lockfile of a project without workspace: the root importer's
		// fields are at the top level.
		imp := &importer{path: ".", line: max(topLine, topSpec)}
		for _, group := range slices.Sorted(maps.Keys(topGroups)) {
			if err == nil {
				err = d.parseGroup(imp, group, topGroups[group])
			}
		}
		d.importers = append(d.importers, imp)
	}
	if err != nil {
		return nil, err
	}

	if f == v9 {
		err = d.parseV9(ctx, packages, snapshots)
	} else {
		if snapshots != nil {
			return nil, fmt.Errorf("lockfile version %s has an unexpected \"snapshots\" section", version)
		}
		err = d.parseV5V6(ctx, packages)
	}
	if err != nil {
		return nil, err
	}
	return d, nil
}

// checkImporterPath rejects importer keys that are not clean relative
// directory paths.
func checkImporterPath(p string) error {
	if p == "" || strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return fmt.Errorf("invalid importer path %q", p)
	}
	return nil
}

// parseImporter reads one entry of "importers".
func (d *document) parseImporter(p string, line int, v *yaml.Node) (*importer, error) {
	imp := &importer{path: p, line: line}
	err := eachPair(v, fmt.Sprintf("importers[%q]", p), func(key string, _ int, g *yaml.Node) error {
		if _, ok := importerGroups[key]; ok {
			return d.parseGroup(imp, key, g)
		}
		if importerMeta[key] {
			return nil
		}
		// An unknown field could hold dependencies this adapter would miss.
		return fmt.Errorf("line %d: importer %q has an unknown field %q", g.Line, p, key)
	})
	return imp, err
}

// parseGroup reads one dependency group of an importer. Format 5 maps
// names to references; later formats map names to a specifier and a
// version (the reference).
func (d *document) parseGroup(imp *importer, group string, g *yaml.Node) error {
	scope := importerGroups[group]
	what := fmt.Sprintf("importers[%q].%s", imp.path, group)
	return eachPair(g, what, func(name string, line int, v *yaml.Node) error {
		if err := npm.CheckName(name); err != nil {
			return fmt.Errorf("line %d: %s: %w", line, what, err)
		}
		var ref string
		if d.format == v5 {
			s, err := scalar(v, fmt.Sprintf("%s[%q]", what, name))
			if err != nil {
				return err
			}
			ref = s
		} else {
			var hasVersion bool
			err := eachPair(v, fmt.Sprintf("%s[%q]", what, name), func(key string, _ int, f *yaml.Node) error {
				var err error
				switch key {
				case "version":
					hasVersion = true
					ref, err = scalar(f, fmt.Sprintf("%s[%q].version", what, name))
				case "specifier":
					_, err = scalar(f, fmt.Sprintf("%s[%q].specifier", what, name))
				}
				return err
			})
			if err != nil {
				return err
			}
			if !hasVersion {
				return fmt.Errorf("line %d: %s[%q] has no version", line, what, name)
			}
		}
		if ref == "" {
			return fmt.Errorf("line %d: %s[%q] has an empty version", line, what, name)
		}
		imp.deps = append(imp.deps, dep{name: name, ref: ref, scope: scope, line: line})
		return nil
	})
}

// parseV5V6 reads "packages" of formats 5 and 6, where each entry holds
// both the metadata and the dependencies of one dependency path.
func (d *document) parseV5V6(ctx context.Context, packages *yaml.Node) error {
	if packages == nil {
		return nil
	}
	n := 0
	return eachPair(packages, "packages", func(key string, line int, v *yaml.Node) error {
		if n++; n%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if err := checkDepPath(key); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		m := &meta{key: key, line: line}
		nd := &node{depPath: key, line: line, meta: m}
		what := fmt.Sprintf("packages[%q]", key)
		err := eachPair(v, what, func(field string, _ int, f *yaml.Node) error {
			fwhat := what + "." + field
			switch field {
			case "dev":
				b, err := boolean(f, fwhat)
				nd.dev = &b
				return err
			case "optional":
				b, err := boolean(f, fwhat)
				nd.optional = b
				return err
			case "dependencies", "optionalDependencies":
				return nd.parseDeps(field, f, fwhat)
			default:
				return m.parseField(field, f, fwhat)
			}
		})
		if err != nil {
			return err
		}
		d.nodes[key] = nd
		return nil
	})
}

// parseV9 reads "packages" (metadata, keyed by name and version) and
// "snapshots" (dependencies, keyed by dependency path) of format 9.
func (d *document) parseV9(ctx context.Context, packages, snapshots *yaml.Node) error {
	metas := make(map[string]*meta)
	if packages != nil {
		err := eachPair(packages, "packages", func(key string, line int, v *yaml.Node) error {
			if err := checkDepPath(key); err != nil {
				return fmt.Errorf("line %d: %w", line, err)
			}
			if strings.Contains(key, "(") {
				return fmt.Errorf("line %d: package key %q has a peer dependency suffix", line, key)
			}
			m := &meta{key: key, line: line}
			what := fmt.Sprintf("packages[%q]", key)
			err := eachPair(v, what, func(field string, _ int, f *yaml.Node) error {
				switch field {
				case "dependencies", "optionalDependencies", "dev", "optional":
					return fmt.Errorf("line %d: %s.%s belongs in snapshots in lockfile version 9", f.Line, what, field)
				}
				return m.parseField(field, f, what+"."+field)
			})
			if err != nil {
				return err
			}
			metas[key] = m
			return nil
		})
		if err != nil {
			return err
		}
	}
	used := make(map[string]bool, len(metas))
	if snapshots != nil {
		n := 0
		err := eachPair(snapshots, "snapshots", func(key string, line int, v *yaml.Node) error {
			if n++; n%checkEvery == 0 {
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			if err := checkDepPath(key); err != nil {
				return fmt.Errorf("line %d: %w", line, err)
			}
			base, _, err := cutPeers(key)
			if err != nil {
				return fmt.Errorf("line %d: %w", line, err)
			}
			m, ok := metas[base]
			if !ok {
				return fmt.Errorf("line %d: snapshot %q has no entry in packages", line, key)
			}
			used[base] = true
			nd := &node{depPath: key, line: line, meta: m}
			what := fmt.Sprintf("snapshots[%q]", key)
			err = eachPair(v, what, func(field string, _ int, f *yaml.Node) error {
				fwhat := what + "." + field
				switch field {
				case "optional":
					b, err := boolean(f, fwhat)
					nd.optional = b
					return err
				case "dependencies", "optionalDependencies":
					return nd.parseDeps(field, f, fwhat)
				case "transitivePeerDependencies":
					if f.Kind != yaml.SequenceNode {
						return fmt.Errorf("line %d: %s must be a list", f.Line, fwhat)
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
			d.nodes[key] = nd
			return nil
		})
		if err != nil {
			return err
		}
	}
	// A package without a snapshot is still installed; it has no
	// dependencies.
	for key, m := range metas {
		if !used[key] {
			d.nodes[key] = &node{depPath: key, line: m.line, meta: m}
		}
	}
	return nil
}

// parseDeps reads a dependency group of a package.
func (nd *node) parseDeps(group string, f *yaml.Node, what string) error {
	scope := domain.ScopeProd
	if group == "optionalDependencies" {
		scope = domain.ScopeOptional
	}
	return stringMap(f, what, func(name string, line int, ref string) error {
		if err := npm.CheckName(name); err != nil {
			return fmt.Errorf("line %d: %s: %w", line, what, err)
		}
		if ref == "" {
			return fmt.Errorf("line %d: %s[%q] is empty", line, what, name)
		}
		nd.deps = append(nd.deps, dep{name: name, ref: ref, scope: scope, line: line})
		return nil
	})
}

// parseField reads a metadata field of a package. Fields that carry no
// information for the dependency graph are only checked for their type
// where it matters.
func (m *meta) parseField(field string, f *yaml.Node, what string) error {
	var err error
	switch field {
	case "name":
		m.name, err = scalar(f, what)
		if err == nil {
			err = npm.CheckName(m.name)
		}
	case "version":
		m.version, err = scalar(f, what)
	case "resolution":
		err = m.res.parse(f, what)
	case "peerDependencies":
		m.peers = make(map[string]bool)
		err = stringMap(f, what, func(name string, _ int, _ string) error {
			m.peers[name] = true
			return nil
		})
	}
	if err != nil {
		return fmt.Errorf("line %d: %w", f.Line, err)
	}
	return nil
}

// parse reads a "resolution" mapping. Unknown keys are rejected: a new
// kind of source must not be mistaken for a registry package.
func (r *resolution) parse(f *yaml.Node, what string) error {
	fields := 0
	err := eachPair(f, what, func(key string, _ int, v *yaml.Node) error {
		fields++
		if key == "variants" {
			var err error
			r.variations, err = parseVariations(v, what+"."+key)
			return err
		}
		s, err := scalar(v, what+"."+key)
		if err != nil {
			return err
		}
		switch key {
		case "integrity":
			r.integrity = s
		case "tarball":
			r.tarball = s
		case "type":
			r.typ = s
		case "directory":
			r.directory = s
		case "repo":
			r.repo = s
		case "commit":
			r.commit = s
		case "path":
			r.subpath = s
		case "gitHosted":
			// Whether a tarball comes from a git host; the tarball says it.
		default:
			return fmt.Errorf("%s has an unknown field %q", what, key)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if r.variations != nil && r.typ != "variations" {
		return fmt.Errorf("%s has variants but the type %q", what, r.typ)
	}
	switch r.typ {
	case "variations":
		if r.variations == nil || fields != 2 {
			return fmt.Errorf("%s: a variations resolution needs variants and nothing else", what)
		}
	case "":
		if r.integrity == "" && r.tarball == "" {
			return fmt.Errorf("%s has neither an integrity nor a tarball", what)
		}
	case "git":
		if r.repo == "" || r.commit == "" {
			return fmt.Errorf("%s: a git resolution needs a repo and a commit", what)
		}
	case "directory":
		if r.directory == "" {
			return fmt.Errorf("%s: a directory resolution needs a directory", what)
		}
	default:
		return fmt.Errorf("%s has an unsupported type %q", what, r.typ)
	}
	return nil
}

// checkDepPath rejects dependency paths with characters pnpm never
// writes.
func checkDepPath(p string) error {
	if p == "" || strings.ContainsAny(p, "\x00\n\r\t ") {
		return fmt.Errorf("invalid dependency path %q", p)
	}
	return nil
}

// checkEvery is how many entries are read between context checks.
const checkEvery = 1024
