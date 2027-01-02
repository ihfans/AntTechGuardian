// SPDX-License-Identifier: AGPL-3.0-or-later

// Package pnpmworkspace reads pnpm-workspace.yaml and the files it includes.
//
// It is apart from the adapter of pnpm because the one of npm needs it too: a
// package.json without a lockfile does not tell the package manager.
package pnpmworkspace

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

// Name is the name of the file.
const Name = "pnpm-workspace.yaml"

// Bounds of the files: the size of each one, and the number and the size
// together of those that a pnpm-workspace.yaml includes.
const (
	MaxSize         = 1 << 20
	MaxIncludes     = 100
	MaxIncludedSize = 4 << 20
)

// maxDelegated bounds the settings that are listed for one source.
const maxDelegated = 1000

// Include is an entry of "include".
type Include struct {
	// File is the file, or "" for a package and for what cannot be read.
	File string
	// Data is its content. What is longer than [MaxSize] is not complete.
	Data []byte
	// Package is set for a package, whose settings are not part of the project.
	Package bool
	// Settings are those that the source may define.
	Settings *yaml.Node

	dir string // of the file, as the entry writes it
}

// ReadIncludes reads the files that the value n of "include" in file names.
// An entry without a file and without Package stands for something that pnpm
// refuses or that is not in the scan.
func ReadIncludes(fsys fs.FS, file string, n *yaml.Node) (out []Include) {
	if n = Target(n); n.IsZero() || IsNull(n) {
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return []Include{{}}
	}
	size := 0
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, settings := Target(n.Content[i]), Target(n.Content[i+1])
		if len(out) == MaxIncludes || size > MaxIncludedSize {
			return append(out, Include{})
		}
		if key.Kind != yaml.ScalarNode || key.Tag == "!!merge" || key.Value == "" || len(settings.Content) > maxDelegated {
			out = append(out, Include{})
			continue
		}
		if !strings.HasPrefix(key.Value, "./") && !strings.HasPrefix(key.Value, "../") {
			out = append(out, Include{Package: true, Settings: settings})
			continue
		}
		in := Include{Settings: settings, dir: path.Dir(key.Value)}
		p := path.Join(path.Dir(file), key.Value)
		if ext := path.Ext(p); fs.ValidPath(p) && (ext == ".yaml" || ext == ".yml") {
			if data, err := ReadFile(fsys, p); err == nil {
				in.File, in.Data = p, data
				size += len(data)
			}
		}
		out = append(out, in)
	}
	return out
}

// ReadFile reads a file of settings. One that is too large is cut off
// after MaxSize+1 bytes, so that its length tells.
func ReadFile(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxSize+1))
}

// permits reports whether the source may define a setting, for which there
// can be several names. pnpm stops when a file defines any other one.
func (in *Include) permits(names ...string) bool {
	if in.Settings.Kind == yaml.ScalarNode {
		return in.Settings.Value == "*"
	}
	return in.Settings.Kind == yaml.SequenceNode && slices.ContainsFunc(in.Settings.Content, func(s *yaml.Node) bool {
		s = Target(s)
		return s.Kind == yaml.ScalarNode && slices.Contains(names, s.Value)
	})
}
