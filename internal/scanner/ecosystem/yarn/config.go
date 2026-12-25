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

// configRegistries is like [npm.ConfigRegistries] for the .yarnrc.yml of Yarn
// 2 and later: the default registry and those of scopes.
func configRegistries(fsys fs.FS, dir string) []domain.RegistryRef {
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
		if n.Kind != yaml.ScalarNode {
			return false
		}
		if n.Value != "" {
			out = append(out, npm.ConfigRegistry(p, n.Line, scope, n.Value))
		}
		return true
	}
	ok := eachPair(doc.Content[0], rcName, func(key string, _ int, v *yaml.Node) error {
		switch key {
		case "npmRegistryServer":
			if !server("", v) {
				return errNotRead
			}
		case "npmScopes":
			return eachPair(v, key, func(name string, _ int, scope *yaml.Node) error {
				return eachPair(scope, key, func(key string, _ int, v *yaml.Node) error {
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

var errNotRead = errors.New("not read")
