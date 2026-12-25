// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// pipfileLockEntry is one package of a Pipfile.lock section.
type pipfileLockEntry struct {
	Version  string   `json:"version"`
	Hashes   []string `json:"hashes"`
	Markers  string   `json:"markers"`
	Extras   []string `json:"extras"`
	Index    string   `json:"index"`
	Git      string   `json:"git"`
	Ref      string   `json:"ref"`
	Path     string   `json:"path"`
	File     string   `json:"file"`
	Editable bool     `json:"editable"`
}

type pipfileLockMeta struct {
	PipfileSpec *int `json:"pipfile-spec"`
	Sources     []struct {
		Name      string `json:"name"`
		URL       string `json:"url"`
		VerifySSL *bool  `json:"verify_ssl"`
	} `json:"sources"`
}

// pipfileSectionScope maps the Pipfile.lock sections to scopes. Other
// sections are Pipenv package categories, whose scope is not known.
var pipfileSectionScope = map[string]domain.Scope{
	"default": domain.ScopeProd,
	"develop": domain.ScopeDev,
}

// pipfileCategory maps Pipfile tables to the corresponding lockfile
// sections.
var pipfileCategory = map[string]string{
	"packages":     "default",
	"dev-packages": "develop",
}

// parsePipfileLock parses a Pipenv lockfile. The lockfile lists every
// package flat, without dependency relations, so direct dependencies come
// from the Pipfile next to it; packages not listed there are transitive.
func parsePipfileLock(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := decodeJSONStrict(data, &raw); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	metaRaw, ok := raw["_meta"]
	if !ok {
		return nil, fmt.Errorf("%s: missing _meta, not a Pipfile.lock", p)
	}
	var meta pipfileLockMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return nil, fmt.Errorf("%s: _meta: %w", p, err)
	}
	if meta.PipfileSpec == nil || *meta.PipfileSpec != 6 {
		return nil, fmt.Errorf("%s: unsupported pipfile-spec (supported: 6)", p)
	}
	direct, searchesAll, found, err := readPipfileDirect(fsys, sibling(p, pipfile))
	if err != nil {
		return nil, err
	}
	b := newBuilder(ctx)
	sources := map[string]string{}
	for _, s := range meta.Sources {
		if _, dup := sources[s.Name]; dup {
			sources[s.Name] = "" // ambiguous: any source is possible
		} else {
			sources[s.Name] = s.URL
		}
		b.registry(domain.RegistryIndex, s.URL, domain.Location{Path: p})
		if s.VerifySSL != nil && !*s.VerifySSL {
			b.registry(domain.RegistryTrustedHost, s.URL, domain.Location{Path: p})
		}
	}
	for _, section := range sortedKeys(raw) {
		if section == "_meta" {
			continue
		}
		var entries map[string]pipfileLockEntry
		if err := json.Unmarshal(raw[section], &entries); err != nil {
			return nil, fmt.Errorf("%s: section %q: %w", p, section, err)
		}
		scope := pipfileSectionScope[section]
		for _, name := range sortedKeys(entries) {
			e := entries[name]
			if !validName(name) {
				return nil, fmt.Errorf("%s: invalid package name %q", p, name)
			}
			loc := domain.Location{Path: p}
			isDirect := direct[section][normalizeName(name)]
			req := domain.Requirement{
				Name: name, Extras: e.Extras, Marker: e.Markers, Hashes: e.Hashes,
				Editable: e.Editable, Scope: scope, Location: loc,
			}
			switch {
			case e.Git != "":
				// A VCS checkout: the lockfile pins a commit, not a
				// release version.
				req.Kind = domain.RequirementVCS
				req.Source = stripCredentials(e.Git)
				if e.Ref != "" {
					req.Source += "@" + e.Ref
				}
				b.requirement(req)
				continue
			case e.Path != "" || e.File != "":
				src := e.Path
				if src == "" {
					src = e.File
				}
				req.Kind = sourceKind(src)
				req.Source = stripCredentials(src)
				b.requirement(req)
				continue
			}
			version, ok := strings.CutPrefix(e.Version, "==")
			if !ok || strings.TrimSpace(version) == "" || strings.HasSuffix(version, ".*") {
				return nil, fmt.Errorf("%s: package %s has no pinned version (%q)", p, name, e.Version)
			}
			rel := domain.RelationshipUnknown
			if found {
				rel = domain.RelationshipTransitive
			}
			index := pipfileIndex(sources, e.Index)
			if searchesAll {
				index = "" // every source is asked, whatever the entry names
			}
			key, err := b.addFrom(name, normalizeVersion(version), nil, scope, rel, loc,
				domain.Origin{Index: index, Integrity: strings.Join(e.Hashes, " ")})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			if isDirect {
				if err := b.root(key); err != nil {
					return nil, err
				}
			}
		}
	}
	return b.result()
}

// pipfileIndex returns the URL of the source an entry names, or nothing when
// it names none or one the lockfile does not define.
func pipfileIndex(sources map[string]string, name string) string {
	if name == "" {
		return ""
	}
	return sources[name]
}

// decodeJSONStrict decodes exactly one JSON value.
func decodeJSONStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON document")
	}
	return nil
}

// readPipfileDirect reads the package names a Pipfile declares, per
// lockfile section, and whether it sets install_search_all_sources, which the
// lockfile does not record. found is false when there is no Pipfile.
func readPipfileDirect(fsys fs.FS, p string) (direct map[string]map[string]bool, searchesAll, found bool, err error) {
	data, err := readOptional(fsys, p)
	if err != nil || data == nil {
		return nil, false, false, err
	}
	tables, err := decodePipfile(p, data)
	if err != nil {
		return nil, false, false, err
	}
	out := map[string]map[string]bool{}
	for table, pkgs := range tables {
		m := map[string]bool{}
		for name := range pkgs {
			m[normalizeName(name)] = true
		}
		out[table] = m
	}
	return out, readPipfileSources(data).all, true, nil
}

// pipfileNonPackageTables are the Pipfile tables that do not list packages.
var pipfileNonPackageTables = map[string]bool{
	"source": true, "requires": true, "scripts": true, "pipenv": true,
}

// decodePipfile returns the package tables of a Pipfile keyed by their
// lockfile section name ("default", "develop" or the category name).
func decodePipfile(p string, data []byte) (map[string]map[string]any, error) {
	var raw map[string]any
	if _, err := toml.Decode(string(data), &raw); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	out := map[string]map[string]any{}
	for table, v := range raw {
		if pipfileNonPackageTables[table] {
			continue
		}
		pkgs, ok := v.(map[string]any)
		if !ok {
			continue
		}
		section := table
		if s, ok := pipfileCategory[table]; ok {
			section = s
		}
		for name := range pkgs {
			if !validName(name) {
				return nil, fmt.Errorf("%s: invalid package name %q in [%s]", p, name, table)
			}
		}
		out[section] = pkgs
	}
	return out, nil
}

// pipfileSources are the package indexes that a Pipfile declares, as
// [domain.RegistryURL] keeps them.
type pipfileSources struct {
	urls   []string
	byName map[string][]string
	// all is set when an installation asks every source for every package
	// (install_search_all_sources).
	all bool
}

// readPipfileSources reads the [[source]] tables of a Pipfile. It returns no
// sources when there are none, since the configuration of pip then decides,
// and when one of them is not what Pipenv expects.
func readPipfileSources(data []byte) pipfileSources {
	var f map[string]any
	if _, err := toml.Decode(string(data), &f); err != nil {
		return pipfileSources{}
	}
	tables, _ := f["source"].([]map[string]any)
	s := pipfileSources{byName: map[string][]string{}}
	settings, _ := f["pipenv"].(map[string]any)
	s.all, _ = settings["install_search_all_sources"].(bool)
	for _, t := range tables {
		raw, _ := t["url"].(string)
		if raw == "" {
			return pipfileSources{}
		}
		u := domain.RegistryURL(raw)
		s.urls = append(s.urls, u)
		if name, _ := t["name"].(string); name != "" {
			s.byName[name] = append(s.byName[name], u)
		}
	}
	return s
}

// of returns the indexes that Pipenv may ask for a package entry, or nothing
// when the file does not say it for certain. Current releases ask one: the
// one that the entry names, else the first. Releases before 2022.3.23 asked
// all of them for a package that names none.
func (s pipfileSources) of(entry any) []string {
	table, _ := entry.(map[string]any)
	index, stated := table["index"]
	if !stated {
		return slices.Clone(s.urls)
	}
	name, _ := index.(string)
	named := s.byName[name]
	switch {
	case len(named) != 1:
		return nil
	case s.all:
		return slices.Clone(s.urls)
	}
	return slices.Clone(named)
}

// pipfileLocked returns the normalized names that the Pipfile.lock next to p
// records, in any section. One that is missing or cannot be read records
// nothing here; the latter is reported when the lockfile itself is parsed.
func pipfileLocked(fsys fs.FS, p string) map[string]bool {
	names := map[string]bool{}
	data, err := readFile(fsys, sibling(p, pipfileLock))
	if err != nil {
		return names
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(data, &raw) != nil {
		return names
	}
	for section, v := range raw {
		var entries map[string]json.RawMessage
		if section == "_meta" || json.Unmarshal(v, &entries) != nil {
			continue
		}
		for name := range entries {
			names[normalizeName(name)] = true
		}
	}
	return names
}

// parsePipfile parses a Pipenv manifest. Every declaration is reported as a
// requirement: pinned ones ("==1.2.3") resolve to a package, the rest stay
// unresolved. Left out is what a Pipfile.lock next to it records: that is the
// source of truth, and its parser reports it. A declaration that was added
// after the last lock is therefore still reported.
func parsePipfile(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	tables, err := decodePipfile(p, data)
	if err != nil {
		return nil, err
	}
	b := newBuilder(ctx)
	locked, sources := pipfileLocked(fsys, p), readPipfileSources(data)
	for _, section := range sortedKeys(tables) {
		scope := pipfileSectionScope[section]
		pkgs := tables[section]
		for _, name := range sortedKeys(pkgs) {
			if locked[normalizeName(name)] {
				continue
			}
			req := domain.Requirement{Name: name, Kind: domain.RequirementRegistry, Scope: scope, Location: domain.Location{Path: p}}
			spec := ""
			switch v := pkgs[name].(type) {
			case string:
				spec = v
			case map[string]any:
				s, _ := v["version"].(string)
				spec = s
				req.Marker, _ = v["markers"].(string)
				req.Editable, _ = v["editable"].(bool)
				if ex, ok := v["extras"].([]any); ok {
					for _, e := range ex {
						if s, ok := e.(string); ok {
							req.Extras = append(req.Extras, s)
						}
					}
				}
				for _, k := range []string{"git", "hg", "svn", "bzr"} {
					if u, ok := v[k].(string); ok && u != "" {
						req.Kind = domain.RequirementVCS
						req.Source = stripCredentials(u)
						if ref, ok := v["ref"].(string); ok && ref != "" {
							req.Source += "@" + ref
						}
					}
				}
				for _, k := range []string{"path", "file"} {
					if u, ok := v[k].(string); ok && u != "" {
						req.Kind = sourceKind(u)
						req.Source = stripCredentials(u)
					}
				}
			default:
				return nil, fmt.Errorf("%s: package %s has a value of type %T", p, name, v)
			}
			if req.Kind == domain.RequirementRegistry {
				req.Registries = sources.of(pkgs[name])
			}
			spec = strings.TrimSpace(spec)
			if spec == "*" {
				spec = ""
			}
			if req.Kind == domain.RequirementRegistry && spec != "" {
				r, err := parsePEP508(name + spec)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", p, err)
				}
				req.Specifier = r.Specifier
				if v, err := pinnedVersion(r.Set); err == nil {
					key, err := b.add(name, v, nil, scope, domain.RelationshipDirect, req.Location)
					if err != nil {
						return nil, fmt.Errorf("%s: %w", p, err)
					}
					if err := b.root(key); err != nil {
						return nil, err
					}
					req.Package = key
				}
			}
			b.requirement(req)
		}
	}
	return b.result()
}
