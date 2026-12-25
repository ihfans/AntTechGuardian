// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"
)

// rcName is the configuration file of a Yarn 2 project, which holds the
// dependency catalogs.
const rcName = ".yarnrc.yml"

// maxRCSize bounds the configuration file read for catalogs.
const maxRCSize = 1 << 20

// catalogRange returns the range a "catalog:" or "catalog:name" range
// stands for: Yarn 4 replaces it with the range the catalog of the
// project's .yarnrc.yml lists for the package ("catalog" for the default
// catalog, "catalogs" for named ones) before resolving the dependency.
func (b *builder) catalogRange(name, rng string) (string, error) {
	if b.catalogs == nil {
		c, err := readCatalogs(b.fsys, path.Join(b.dir, rcName))
		if err != nil {
			return "", err
		}
		b.catalogs = c
	}
	catalog := strings.TrimPrefix(rng, "catalog:")
	r, ok := b.catalogs[catalog][name]
	if !ok {
		if catalog == "" {
			return "", fmt.Errorf("the default catalog of %s has no entry for it", rcName)
		}
		return "", fmt.Errorf("catalog %q of %s has no entry for it", catalog, rcName)
	}
	if strings.HasPrefix(r, "catalog:") {
		return "", fmt.Errorf("catalog entry %q refers to another catalog", r)
	}
	return r, nil
}

// readCatalogs reads the catalogs of a .yarnrc.yml. The default catalog
// has the empty name.
func readCatalogs(fsys fs.FS, p string) (map[string]map[string]string, error) {
	data, err := fs.ReadFile(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("it uses a catalog, but there is no %s", p)
	}
	if err != nil {
		return nil, err
	}
	if len(data) > maxRCSize {
		return nil, fmt.Errorf("%s is larger than %d KiB", p, maxRCSize>>10)
	}
	root, err := loadDocument(data)
	if err != nil {
		// The error can quote the file, which can hold credentials.
		return nil, fmt.Errorf("%s is not valid YAML, or uses anchors, aliases, tags or duplicate keys", p)
	}
	out := map[string]map[string]string{}
	read := func(name string, n *yaml.Node, what string) error {
		if _, dup := out[name]; dup {
			return fmt.Errorf("%s: catalog %q is defined twice", p, name)
		}
		c := map[string]string{}
		err := stringMap(n, what, func(pkg string, line int, rng string) error {
			if err := checkDepName(fmt.Sprintf("line %d", line), pkg); err != nil {
				return err
			}
			c[pkg] = rng
			return nil
		})
		out[name] = c
		return err
	}
	err = eachPair(root, rcName, func(key string, _ int, v *yaml.Node) error {
		switch key {
		case "catalog":
			return read("", v, key)
		case "catalogs":
			return eachPair(v, key, func(name string, _ int, c *yaml.Node) error {
				if name == "" {
					return errors.New("a named catalog has no name")
				}
				return read(name, c, fmt.Sprintf("catalogs[%q]", name))
			})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return out, nil
}
