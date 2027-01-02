// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"errors"
	"io/fs"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// upwards returns what read finds in dir and in its parent directories, up to
// the root of the scan.
func upwards(fsys fs.FS, dir string, read func(fsys fs.FS, dir string) []domain.RegistryRef) []domain.RegistryRef {
	var out []domain.RegistryRef
	for d := path.Clean(dir); ; d = path.Dir(d) {
		out = append(out, read(fsys, d)...)
		if d == "." || d == "/" {
			return out
		}
	}
}

// configRegistries returns the registries of the .yarnrc.yml files in dir and
// its parent directories. Yarn 2 and later merge them all, key by key. The
// nearest file wins, unless it says otherwise with "onConflict"
// (https://github.com/yarnpkg/berry/blob/master/packages/yarnpkg-core/sources/configUtils.ts).
// All are returned, because a name that one of them sends to another registry
// can be private.
func configRegistries(fsys fs.FS, dir string) []domain.RegistryRef {
	return upwards(fsys, dir, folderRegistries)
}

// folderRegistries is like [npm.ConfigRegistries] for the .yarnrc.yml in dir:
// the default registry and those of scopes.
func folderRegistries(fsys fs.FS, dir string) []domain.RegistryRef {
	p := path.Join(dir, rcName)
	data, err := fs.ReadFile(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	unreadable := []domain.RegistryRef{npm.ConfigRegistry(p, 0, "", "")}
	if err != nil || len(data) > maxRCSize {
		return unreadable
	}
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) != nil {
		return unreadable
	}
	if len(doc.Content) == 0 {
		return nil // empty
	}
	var out []domain.RegistryRef
	server := func(scope string, n *yaml.Node) bool {
		n = withoutMarker(n)
		if n.Kind != yaml.ScalarNode {
			return false
		}
		if n.Value != "" {
			out = append(out, npm.ConfigRegistry(p, n.Line, scope, n.Value))
		}
		return true
	}
	ok := eachPair(withoutMarker(doc.Content[0]), rcName, func(key string, _ int, v *yaml.Node) error {
		switch key {
		case "npmRegistryServer":
			if !server("", v) {
				return errNotRead
			}
		case "npmScopes":
			return eachPair(withoutMarker(v), key, func(name string, _ int, scope *yaml.Node) error {
				return eachPair(withoutMarker(scope), key, func(key string, _ int, v *yaml.Node) error {
					if key == "npmRegistryServer" && !server("@"+strings.TrimPrefix(name, "@"), v) {
						return errNotRead
					}
					return nil
				})
			})
		}
		return nil
	}) == nil
	if !ok {
		out = append(out, unreadable...)
	}
	return out
}

// withoutMarker returns the value of a setting that says how it is merged with
// those of parent directories: "onConflict" next to a "value", or next to the
// keys of the value itself.
func withoutMarker(n *yaml.Node) *yaml.Node {
	if n.Kind != yaml.MappingNode {
		return n
	}
	marked := false
	var value *yaml.Node
	rest := *n
	rest.Content = nil
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Value == "onConflict" && v.Kind == yaml.ScalarNode {
			marked = true
			continue
		}
		if k.Value == "value" {
			value = v
		}
		rest.Content = append(rest.Content, k, v)
	}
	switch {
	case !marked:
		return n
	case value != nil:
		return value
	}
	return &rest
}

var errNotRead = errors.New("not read")
