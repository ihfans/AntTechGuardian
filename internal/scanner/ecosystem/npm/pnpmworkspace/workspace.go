// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpmworkspace

import (
	"errors"
	"io/fs"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Settings are those that say which projects are in a workspace and what
// replaces their dependencies.
type Settings struct {
	// Packages are the patterns of the members, relative to the workspace.
	Packages []string
	// Overrides maps selectors to specifiers.
	Overrides map[string]string
	// Catalogs holds the catalogs by name. The default one is "default".
	Catalogs map[string]map[string]string
	// Unknown is set when there can be other overrides or catalogs, because
	// a file cannot be read or pnpm refuses it.
	Unknown bool
	// PackagesUnknown says the same of the members.
	PackagesUnknown bool
	// Hooks is set when the settings name code or packages that can change
	// dependencies.
	Hooks bool
}

// unknown records that a file could hold anything.
func (s *Settings) unknown() { s.Unknown, s.PackagesUnknown = true, true }

// rootOwner is the source of the settings in the pnpm-workspace.yaml itself;
// the others are numbered.
const rootOwner = -1

// reader merges the settings of the files.
type reader struct {
	Settings
	// owners holds the source of each setting: "overrides", "packages",
	// "catalogs.<name>", or "catalogs" for all of them. pnpm stops when there
	// are two.
	owners map[string]int
	// catalogSources are the sources that own any catalog.
	catalogSources map[int]bool
	walk           walker
	// config is set when there are packages of settings.
	config bool
}

// Read reads the pnpm-workspace.yaml at file and the files it includes. What
// cannot be read is not an error but makes the settings unknown.
func Read(fsys fs.FS, file string) Settings {
	r := reader{owners: map[string]int{}, catalogSources: map[int]bool{}, walk: walker{left: maxEntries}}
	data, err := ReadFile(fsys, file)
	if err != nil {
		r.unknown()
		return r.Settings
	}
	f, ok := r.add(data, nil, rootOwner, file)
	if !ok {
		return r.Settings
	}
	var includes []Include
	if n := f["include"]; n != nil {
		includes = ReadIncludes(fsys, file, n)
	}
	// A source owns what is delegated to it, even when it leaves it out.
	for i := range includes {
		for _, setting := range includes[i].delegated() {
			if !r.own(setting, i) {
				r.unknown()
			}
		}
	}
	for i := range includes {
		in := &includes[i]
		switch {
		case in.Package:
		case in.File == "":
			r.unknown()
		default:
			if f, ok := r.add(in.Data, in, i, file); ok && f["include"] != nil {
				r.unknown() // pnpm does not allow another level
			}
		}
	}
	for i := range includes {
		// The settings of a package are not in the scan. pnpm wants a list of
		// them, and the package among the declared ones.
		if in := &includes[i]; in.Package && (!r.config || in.Settings.Kind != yaml.SequenceNode || len(in.delegated()) > 0) {
			r.unknown()
		}
	}
	return r.Settings
}

// add adds the settings of one file and returns its fields; in is nil for the
// workspace file itself. It returns false when the file cannot be read.
func (r *reader) add(data []byte, in *Include, source int, root string) (f map[string]*yaml.Node, ok bool) {
	var doc yaml.Node
	err := errors.New("too large")
	if len(data) <= MaxSize {
		err = yaml.Unmarshal(data, &doc)
	}
	if err == nil && len(doc.Content) > 0 {
		f, err = r.walk.entries(doc.Content[0])
	}
	overrides, errOverrides := r.walk.section(f["overrides"], "rules", "unused")
	catalog, errCatalog := r.walk.section(f["catalog"], "entries", "mode", "defaultSaveTarget", "unused")
	catalogs := map[string]map[string]string{}
	named, errCatalogs := r.walk.entries(f["catalogs"])
	for name, n := range named {
		var errCatalog error
		catalogs[name], errCatalog = r.walk.specifiers(n)
		errCatalogs = errors.Join(errCatalogs, errCatalog)
	}
	if errors.Join(err, errOverrides, errCatalog, errCatalogs) != nil {
		r.unknown()
		return nil, false
	}
	r.config = r.config || f["configDependencies"] != nil
	r.Hooks = r.Hooks || r.config || f["pnpmfile"] != nil

	allowed := func(setting string, names ...string) bool {
		return r.own(setting, source) && (in == nil || in.permits(append(names, setting)...))
	}
	if f["overrides"] != nil {
		if allowed("overrides") {
			r.Overrides = overrides
		} else {
			r.Unknown = true
		}
	}
	addCatalog := func(name string, entries map[string]string, names ...string) {
		if !allowed("catalogs."+name, append(names, "catalogs")...) {
			r.Unknown = true
			return
		}
		if r.Catalogs == nil {
			r.Catalogs = map[string]map[string]string{}
		}
		if r.Catalogs[name] != nil && len(entries) > 0 {
			r.Unknown = true // "catalog" and "catalogs.default" of one file
			return
		}
		r.Catalogs[name] = entries
	}
	if f["catalog"] != nil {
		addCatalog("default", catalog, "catalog")
	}
	for name, entries := range catalogs {
		if name == "default" {
			addCatalog(name, entries, "catalog")
		} else {
			addCatalog(name, entries)
		}
	}
	if n := f["packages"]; n != nil {
		packages, err := list(n)
		if err != nil || !allowed("packages") {
			r.PackagesUnknown = true
			return f, true
		}
		for _, p := range packages {
			if in != nil {
				p = rebase(p, in.dir, path.Dir(root))
			}
			r.Packages = append(r.Packages, p)
		}
	}
	return f, true
}

// own makes source the owner of a setting. It returns false when another one
// has it.
func (r *reader) own(setting string, source int) bool {
	if owner, ok := r.owners[setting]; ok && owner != source {
		return false
	}
	if strings.HasPrefix(setting, "catalogs") {
		if all, ok := r.owners["catalogs"]; ok && all != source {
			return false
		}
		if n := len(r.catalogSources); setting == "catalogs" && (n > 1 || n == 1 && !r.catalogSources[source]) {
			return false
		}
		r.catalogSources[source] = true
	}
	r.owners[setting] = source
	return true
}

// delegated returns the settings of [Settings] that are listed for a source,
// by the names that [reader.own] takes.
func (in *Include) delegated() (out []string) {
	if in.Settings == nil || in.Settings.Kind != yaml.SequenceNode {
		return nil
	}
	for _, s := range in.Settings.Content {
		switch s = Target(s); {
		case s.Kind != yaml.ScalarNode:
		case s.Value == "catalog":
			out = append(out, "catalogs.default")
		case s.Value == "overrides", s.Value == "packages", s.Value == "catalogs", strings.HasPrefix(s.Value, "catalogs."):
			out = append(out, s.Value)
		}
	}
	return out
}

// maxEntries bounds the entries of maps that are read for one workspace. With
// anchors a small file can stand for very many.
const maxEntries = 1 << 20

// walker reads maps. The decoder of the YAML package compares every key with
// every other one, which takes minutes for a file of the largest size.
type walker struct{ left int }

// entries returns the values of a map by key, and nothing for no node or null.
func (w *walker) entries(n *yaml.Node) (map[string]*yaml.Node, error) {
	if n == nil {
		return nil, nil
	}
	if n = Target(n); IsNull(n) {
		return nil, nil
	}
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("not a map")
	}
	if w.left -= 1 + len(n.Content)/2; w.left < 0 {
		return nil, errors.New("too many entries")
	}
	out := make(map[string]*yaml.Node, len(n.Content)/2)
	var merged []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := Target(n.Content[i]), n.Content[i+1]
		if k.Kind != yaml.ScalarNode {
			return nil, errors.New("a key is not a text")
		}
		if k.Tag == "!!merge" {
			if v = Target(v); v.Kind == yaml.SequenceNode {
				merged = append(merged, v.Content...)
			} else {
				merged = append(merged, v)
			}
			continue
		}
		if out[k.Value] != nil {
			return nil, errors.New("a key is there twice")
		}
		out[k.Value] = v
	}
	for _, m := range merged {
		more, err := w.entries(m)
		if err != nil {
			return nil, err
		}
		for k, v := range more {
			if out[k] == nil {
				out[k] = v
			}
		}
	}
	return out, nil
}

// specifiers reads a map of texts.
func (w *walker) specifiers(n *yaml.Node) (map[string]string, error) {
	nodes, err := w.entries(n)
	if nodes == nil || err != nil {
		return nil, err
	}
	out := make(map[string]string, len(nodes))
	for k, v := range nodes {
		switch v = Target(v); {
		case v.Kind != yaml.ScalarNode:
			return nil, errors.New("a specifier is not a text")
		case IsNull(v):
			out[k] = ""
		default:
			out[k] = v.Value
		}
	}
	return out, nil
}

// section reads a map of specifiers, which can be below key when options
// stand next to it:
//
//	overrides:
//	  unused: ignore
//	  rules:
//	    foo: 1.0.0
//
// Without a map there, every key is the name of a package.
func (w *walker) section(n *yaml.Node, key string, options ...string) (map[string]string, error) {
	nodes, err := w.entries(n)
	if err != nil {
		return nil, err
	}
	nested := nodes[key]
	if nested == nil || Target(nested).Kind != yaml.MappingNode {
		return w.specifiers(n)
	}
	delete(nodes, key)
	for _, o := range options {
		delete(nodes, o)
	}
	if len(nodes) > 0 {
		return nil, errors.New("specifiers next to the nested map")
	}
	return w.specifiers(nested)
}

// list reads a list of texts.
func list(n *yaml.Node) (out []string, err error) {
	if n = Target(n); IsNull(n) {
		return nil, nil
	}
	if n.Kind != yaml.SequenceNode {
		return nil, errors.New("not a list")
	}
	for _, v := range n.Content {
		if v = Target(v); v.Kind != yaml.ScalarNode || IsNull(v) {
			return nil, errors.New("an entry is not a text")
		}
		out = append(out, v.Value)
	}
	return out, nil
}

// rebase returns a pattern of an included file, which is relative to the
// directory dir of that file, relative to the workspace. root is the directory
// of the workspace in the scan, and dir is relative to it. A pattern that
// leaves the scan keeps its "..".
func rebase(pattern, dir, root string) string {
	p, negated := strings.CutPrefix(pattern, "!")
	if path.Clean(dir) == "." || p == "" || strings.ContainsRune(`/\~$`, rune(p[0])) {
		return pattern
	}
	p = path.Join(root, dir, strings.ReplaceAll(p, `\`, "/"))
	switch rest, below := strings.CutPrefix(p, root+"/"); {
	case root == ".":
	case p == root:
		p = "."
	case below:
		p = rest
	default:
		p = "../" + p // outside of the workspace, wherever that is
	}
	if negated {
		p = "!" + p
	}
	return p
}

// Target returns the node that an alias stands for, or n itself.
func Target(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return n.Alias
	}
	return n
}

// IsNull reports whether n is a null.
func IsNull(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.Tag == "!!null" }
