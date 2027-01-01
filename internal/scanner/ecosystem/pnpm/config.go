// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// maxIncludes bounds the files that a pnpm-workspace.yaml includes.
const maxIncludes = 100

// configRegistries returns the registries that the .npmrc in dir and the
// pnpm-workspace.yaml of the workspace name. That file is in dir or in the
// nearest parent directory that has one. pnpm lets it win over the .npmrc, but
// both are returned: they are only reported, and npm still reads the .npmrc.
func configRegistries(fsys fs.FS, dir string) []domain.RegistryRef {
	return append(npm.ConfigRegistries(fsys, dir), ownRegistries(fsys, dir)...)
}

// ownRegistries returns the registries of the file that only pnpm reads.
func ownRegistries(fsys fs.FS, dir string) []domain.RegistryRef {
	for d := path.Clean(dir); ; d = path.Dir(d) {
		if p := path.Join(d, workspaceName); exists(fsys, p) {
			return workspaceRegistries(fsys, p)
		}
		if d == "." || d == "/" {
			return nil
		}
	}
}

// workspaceRegistries reads the settings "registry", "registries" and
// "namedRegistries" (https://pnpm.io/registries) of a pnpm-workspace.yaml and
// of the files it includes. Like [npm.ConfigRegistries] it returns no other
// setting and no error: what cannot be read gives a reference without URL.
func workspaceRegistries(fsys fs.FS, file string) []domain.RegistryRef {
	r := registryReader{file: file}
	data, err := fs.ReadFile(fsys, file)
	if err != nil {
		r.unreadable()
		return r.refs
	}
	includes := r.read(data)
	if includes == nil {
		return r.refs
	}
	sources := 0
	r.pairs(includes, func(source, delegated *yaml.Node) {
		if sources++; sources > maxIncludes {
			r.unreadable()
			return
		}
		if !strings.HasPrefix(source.Value, "./") && !strings.HasPrefix(source.Value, "../") {
			if delegatesRegistries(delegated) {
				r.unreadable() // in a package, which is not part of the project
			}
			return
		}
		p := path.Join(path.Dir(file), source.Value)
		if !fs.ValidPath(p) {
			r.unreadable()
			return
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			r.unreadable()
			return
		}
		included := registryReader{file: p}
		if included.read(data) != nil {
			included.unreadable() // pnpm does not allow another level
		}
		r.refs = append(r.refs, included.refs...)
	})
	return r.refs
}

// delegatesRegistries reports whether the settings that a package of settings
// may define can name a registry.
func delegatesRegistries(n *yaml.Node) bool {
	n = target(n)
	if n.Kind != yaml.SequenceNode {
		return true
	}
	for _, s := range n.Content {
		switch s = target(s); {
		case s.Kind != yaml.ScalarNode, s.Value == "*", s.Value == "registry", s.Value == "registries", s.Value == "namedRegistries":
			return true
		}
	}
	return false
}

// registryReader collects the registries of one file.
type registryReader struct {
	file string
	refs []domain.RegistryRef
}

func (r *registryReader) unreadable() {
	r.refs = append(r.refs, npm.ConfigRegistry(r.file, 0, "", ""))
}

// read collects the registries and returns the value of "include", if any.
func (r *registryReader) read(data []byte) (includes *yaml.Node) {
	if len(data) > maxWorkspaceSize {
		r.unreadable()
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc, more yaml.Node
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return nil // empty
	} else if err != nil || len(doc.Content) != 1 {
		r.unreadable()
		return nil
	}
	if !errors.Is(dec.Decode(&more), io.EOF) {
		r.unreadable() // pnpm wants a single document
	}
	r.pairs(doc.Content[0], func(key, v *yaml.Node) {
		switch key.Value {
		case "registry":
			r.url("", v)
		case "registries":
			r.pairs(v, r.registry)
		case "namedRegistries":
			// Which packages come from such a registry is not known: older
			// releases do not note it in the lockfile.
			r.pairs(v, func(_, v *yaml.Node) { r.url("", v) })
		case "include":
			if !isNull(v) {
				includes = v
			}
		}
	})
	return includes
}

// registry reads an entry of "registries": a URL with a table that says what
// the registry is for or, in the older form, a scope with a URL.
func (r *registryReader) registry(key, v *yaml.Node) {
	if t := target(v); t.Kind == yaml.ScalarNode && !isNull(t) {
		scope := ""
		switch {
		case strings.HasPrefix(key.Value, "@"):
			scope = strings.TrimSuffix(key.Value, "@") // "@" alone is the default
		case strings.Contains(key.Value, "://"):
			r.unreadable() // a mix of both forms
		}
		r.url(scope, v)
		return
	}
	eco := domain.EcosystemNPM
	scopes := []string{}
	r.pairs(v, func(field, v *yaml.Node) {
		v = target(v)
		switch field.Value {
		case "ecosystem":
			switch {
			case v.Kind == yaml.ScalarNode && v.Value == "npm", isNull(v):
			case v.Kind == yaml.ScalarNode && v.Value == "cargo":
				eco = domain.EcosystemCratesIO
			case v.Kind == yaml.ScalarNode && v.Value == "pypi":
				eco = domain.EcosystemPyPI
			default:
				r.unreadable()
			}
		case "scopes":
			if v.Kind != yaml.SequenceNode {
				if !isNull(v) {
					r.unreadable()
				}
				return
			}
			for _, s := range v.Content {
				if s = target(s); s.Kind != yaml.ScalarNode || !strings.HasPrefix(s.Value, "@") {
					r.unreadable()
					continue
				}
				scopes = append(scopes, strings.TrimSuffix(s.Value, "@"))
			}
		}
	})
	if len(scopes) == 0 || eco != domain.EcosystemNPM {
		scopes = []string{""}
	}
	for _, scope := range scopes {
		ref := npm.ConfigRegistry(r.file, key.Line, scope, key.Value)
		ref.Ecosystem = eco
		r.refs = append(r.refs, ref)
	}
}

// url adds the registry that a value names.
func (r *registryReader) url(scope string, v *yaml.Node) {
	line := v.Line
	switch v = target(v); {
	case isNull(v):
	case v.Kind != yaml.ScalarNode:
		r.unreadable()
	case v.Value != "":
		r.refs = append(r.refs, npm.ConfigRegistry(r.file, line, scope, v.Value))
	}
}

// pairs calls fn for the entries of a mapping. Anything else than a mapping
// or nothing, and keys that stand for other content, cannot be read.
func (r *registryReader) pairs(n *yaml.Node, fn func(key, v *yaml.Node)) {
	if n = target(n); isNull(n) {
		return
	}
	if n.Kind != yaml.MappingNode {
		r.unreadable()
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := target(n.Content[i])
		if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" || k.Value == "" {
			r.unreadable()
			continue
		}
		fn(k, n.Content[i+1])
	}
}

// target returns the node that an alias stands for, or n itself.
func target(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return n.Alias
	}
	return n
}

func isNull(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.Tag == "!!null" }
