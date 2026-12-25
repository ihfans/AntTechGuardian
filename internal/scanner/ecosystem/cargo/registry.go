// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

import (
	"path"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// cratesIOName is the name that Cargo has for crates.io in "registry".
const cratesIOName = "crates-io"

// configNames are the configuration files of a directory. Cargo reads the
// first one that exists.
var configNames = []string{".cargo/config", ".cargo/config.toml"}

// fromCratesIO reports whether Cargo looks for a registry dependency on
// crates.io, which it does unless the declaration names another registry.
// "registry.default" of the configuration is only for commands such as
// "cargo publish".
func (d decl) fromCratesIO() bool {
	if d.index != "" {
		return d.registry == "" && (d.index == cratesIOGitIndex || d.index == "sparse+"+cratesIOSparseIndex)
	}
	return d.registry == "" || d.registry == cratesIOName
}

// registries finds the registry of the dependencies of a manifest m, whose
// workspace root is root (nil when there is none or it is not known).
type registries struct {
	reader  *manifestReader
	m, root *manifest
	loaded  bool
	configs []map[string]any
	broken  bool // a configuration file cannot be read
}

// of returns the index URL of the registry that Cargo asks for d, as
// [domain.RegistryURL] keeps it, or nothing when the files do not say it for
// certain.
func (r *registries) of(d decl) string {
	r.load()
	if r.m.patched[d.name] || r.root != nil && r.root.patched[d.name] ||
		slices.ContainsFunc(r.configs, func(c map[string]any) bool { return patchedCrates(c)[d.name] }) {
		return "" // Cargo then has a second place to take it from.
	}
	index := d.index
	switch {
	case d.fromCratesIO():
		index = cratesIOSparseIndex
	case d.index != "" && d.registry != "":
		return "" // Cargo refuses both.
	case d.registry != "":
		index = r.named(d.registry)
	}
	return domain.RegistryURL(strings.TrimPrefix(index, "sparse+"))
}

// load reads the configuration files that Cargo reads when it is run in the
// directory of the manifest, as far as they are inside the scanned directory.
func (r *registries) load() {
	if r.loaded {
		return
	}
	r.loaded = true
	for dir := r.m.dir; ; dir = path.Dir(dir) {
		for _, name := range configNames {
			data, err := readOptional(r.reader.fsys, path.Join(dir, name))
			if err == nil && data == nil {
				continue
			}
			var c map[string]any
			if err == nil {
				_, err = toml.Decode(string(data), &c)
			}
			if err != nil || c["include"] != nil {
				r.broken = true
			}
			r.configs = append(r.configs, c)
			break
		}
		if dir == "." {
			return
		}
	}
}

// named returns the index URL that the configuration gives a registry, or
// nothing. Which of several files wins depends on the directory Cargo is run
// in, so they have to agree. A source that replaces another one than crates.io
// is not followed.
func (r *registries) named(name string) string {
	if r.broken {
		return ""
	}
	index := ""
	for _, c := range r.configs {
		sources, _ := c["source"].(map[string]any)
		for source, v := range sources {
			if t, _ := v.(map[string]any); source != cratesIOName && t["replace-with"] != nil {
				return ""
			}
		}
		regs, _ := c["registries"].(map[string]any)
		reg, _ := regs[name].(map[string]any)
		v, stated := reg["index"]
		if !stated {
			continue
		}
		s, ok := v.(string)
		if !ok || s == "" || index != "" && index != s {
			return ""
		}
		index = s
	}
	return index
}

// patchedCrates returns the names of the crates for which the [patch] and
// [replace] tables of a manifest or a configuration file have a source.
func patchedCrates(doc map[string]any) map[string]bool {
	out := map[string]bool{}
	add := func(key string, v any) {
		out[key] = true
		if t, ok := v.(map[string]any); ok {
			if name, ok := t["package"].(string); ok {
				out[name] = true
			}
		}
	}
	patches, _ := doc["patch"].(map[string]any)
	for _, v := range patches {
		t, _ := v.(map[string]any)
		for key, v := range t {
			add(key, v)
		}
	}
	replaced, _ := doc["replace"].(map[string]any)
	for spec, v := range replaced {
		// "name:1.0.0", "name@1.0.0" or "https://host/path#name@1.0.0".
		spec = spec[strings.LastIndexByte(spec, '#')+1:]
		if i := strings.IndexAny(spec, ":@"); i >= 0 {
			spec = spec[:i]
		}
		add(spec, v)
	}
	return out
}
