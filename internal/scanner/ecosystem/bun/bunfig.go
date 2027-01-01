// SPDX-License-Identifier: AGPL-3.0-or-later

package bun

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// bunfigName is the configuration file that only Bun reads, next to the
// package.json of the project (https://bun.com/docs/runtime/bunfig).
const bunfigName = "bunfig.toml"

// maxBunfigSize bounds the configuration file.
const maxBunfigSize = 1 << 20

// configRegistries returns the registries that the .npmrc and the bunfig.toml
// in dir name. Bun lets the latter win, but both are returned: they are only
// reported, and the other package managers still read the .npmrc.
func configRegistries(fsys fs.FS, dir string) []domain.RegistryRef {
	return append(npm.ConfigRegistries(fsys, dir), ownRegistries(fsys, dir)...)
}

// ownRegistries returns the registries of the file that only Bun reads.
func ownRegistries(fsys fs.FS, dir string) []domain.RegistryRef {
	p := path.Join(dir, bunfigName)
	data, err := fs.ReadFile(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || len(data) > maxBunfigSize {
		return []domain.RegistryRef{npm.ConfigRegistry(p, 0, "", "")}
	}
	return bunfigRegistries(p, data)
}

// bunfigRegistries reads install.registry and install.scopes. Like
// [npm.ConfigRegistries] it returns no other setting and no error: what cannot
// be read gives a reference without URL.
func bunfigRegistries(file string, data []byte) []domain.RegistryRef {
	unreadable := npm.ConfigRegistry(file, 0, "", "")
	var doc map[string]any
	if toml.Unmarshal(data, &doc) != nil {
		return []domain.RegistryRef{unreadable}
	}
	var out []domain.RegistryRef
	complete := true
	// A registry is a URL, or a table with the URL next to credentials.
	add := func(scope string, v any) {
		if t, ok := v.(map[string]any); ok {
			if v, ok = t["url"]; !ok {
				return // credentials for the default registry
			}
		}
		url, ok := v.(string)
		complete = complete && ok
		if url != "" {
			out = append(out, npm.ConfigRegistry(file, lineOf(data, url), scope, url))
		}
	}
	install, ok := table(doc, "install")
	complete = complete && ok
	if v, ok := install["registry"]; ok {
		add("", v)
	}
	scopes, ok := table(install, "scopes")
	complete = complete && ok
	for _, name := range slices.Sorted(maps.Keys(scopes)) {
		if name != "" { // Bun skips it.
			add("@"+strings.TrimPrefix(name, "@"), scopes[name])
		}
	}
	if !complete {
		out = append(out, unreadable)
	}
	return out
}

// table returns the table with a name, and false if it is something else.
func table(t map[string]any, name string) (map[string]any, bool) {
	v, ok := t[name]
	if !ok {
		return nil, true
	}
	sub, ok := v.(map[string]any)
	return sub, ok
}

// lineOf returns the first line with the string, or 0 when it is written with
// escapes: the TOML parser does not tell where a value is.
func lineOf(data []byte, s string) int {
	for _, quote := range []string{`"`, `'`, ""} {
		if at := bytes.Index(data, []byte(quote+s+quote)); at >= 0 {
			return 1 + bytes.Count(data[:at], []byte("\n"))
		}
	}
	return 0
}
