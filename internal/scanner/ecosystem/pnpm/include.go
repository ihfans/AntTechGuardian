// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// A pnpm-workspace.yaml can leave settings to other files and to packages of
// settings (https://pnpm.io/config-includes):
//
//	include:
//	  ./config/catalog.yaml: [catalog]
//	  ./config/security.yaml: '*'
//	  '@acme/policy': [trustPolicy]
//
// Only that file can include others, so there is one level and no cycle.

// Bounds of the files that a pnpm-workspace.yaml includes: their number and
// their size together.
const (
	maxIncludes     = 100
	maxIncludedSize = 4 << 20
)

// included is an entry of "include".
type included struct {
	// file is the file, or "" for a package and for what cannot be read.
	file string
	data []byte
	// pkg is set for a package, whose settings are not part of the project.
	pkg bool
	// settings are those that the source may define.
	settings *yaml.Node
}

// readIncludes reads the files that the value n of "include" in file names.
// An entry without a file and without pkg stands for something that pnpm
// refuses or that is not in the scan.
func readIncludes(fsys fs.FS, file string, n *yaml.Node) (out []included) {
	if n = target(n); n.IsZero() || isNull(n) {
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return []included{{}}
	}
	size := 0
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, settings := target(n.Content[i]), target(n.Content[i+1])
		if len(out) == maxIncludes || size > maxIncludedSize {
			return append(out, included{})
		}
		if key.Kind != yaml.ScalarNode || key.Tag == "!!merge" || key.Value == "" {
			out = append(out, included{})
			continue
		}
		if !strings.HasPrefix(key.Value, "./") && !strings.HasPrefix(key.Value, "../") {
			out = append(out, included{pkg: true, settings: settings})
			continue
		}
		in := included{settings: settings}
		p := path.Join(path.Dir(file), key.Value)
		if ext := path.Ext(p); fs.ValidPath(p) && (ext == ".yaml" || ext == ".yml") {
			if data, err := readSettings(fsys, p); err == nil {
				in.file, in.data = p, data
				size += len(data)
			}
		}
		out = append(out, in)
	}
	return out
}

// readSettings reads a file of settings. One that is too large is cut off
// after maxWorkspaceSize+1 bytes, so that its length tells.
func readSettings(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxWorkspaceSize+1))
}

// permits reports whether the source may define a setting, for which there
// can be several names. pnpm stops when a file defines any other one.
func (in included) permits(names ...string) bool {
	if in.settings.Kind == yaml.ScalarNode {
		return in.settings.Value == "*"
	}
	return in.settings.Kind == yaml.SequenceNode && slices.ContainsFunc(in.settings.Content, func(s *yaml.Node) bool {
		s = target(s)
		return s.Kind == yaml.ScalarNode && slices.Contains(names, s.Value)
	})
}
