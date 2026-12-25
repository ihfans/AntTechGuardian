// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

const (
	// minBerryVersion and maxBerryVersion bound the supported
	// "__metadata.version" values: 4 (Yarn 2.x and 3.0), 5 (Yarn 3.1), 6
	// (Yarn 3.2 to 3.8), 7 (Yarn 4 release candidates) and 8 to 10 (Yarn
	// 4). The entries have the same fields in all of them.
	minBerryVersion = 4
	maxBerryVersion = 10
	// maxDepth bounds the nesting of the YAML document. Yarn lockfiles
	// nest four levels deep (entry, field, dependency, meta field).
	maxDepth = 8
)

// isBerry reports whether a lockfile is in the YAML format of Yarn 2 and
// later, that is, not in the Yarn 1 format: Yarn 1 always starts its
// lockfiles with the v1Header comment.
func isBerry(data []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == v1Header {
			return false
		}
		if line != "" && !strings.HasPrefix(line, "#") {
			return true
		}
	}
	return true
}

// berryFields lists the fields of a Yarn 2 lockfile entry.
var berryFields = map[string]bool{
	"version": true, "resolution": true, "dependencies": true, "peerDependencies": true,
	"dependenciesMeta": true, "peerDependenciesMeta": true, "bin": true, "checksum": true,
	"conditions": true, "languageName": true, "linkType": true,
}

// parseBerry parses a lockfile of Yarn 2 or later.
func parseBerry(ctx context.Context, data []byte) (*lockfile, error) {
	root, err := loadDocument(data)
	if err != nil {
		return nil, err
	}
	lf := newLockfile(true)
	hasMeta := false
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == "__metadata" {
			if err := checkMetadata(root.Content[i+1]); err != nil {
				return nil, err
			}
			hasMeta = true
		}
	}
	if !hasMeta {
		return nil, fmt.Errorf("not a Yarn lockfile: missing %q or a __metadata entry", v1Header)
	}
	resolutions := make(map[string]int)
	for i := 0; i < len(root.Content); i += 2 {
		if (i/2)%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		k, v := root.Content[i], root.Content[i+1]
		if k.Value == "__metadata" {
			continue
		}
		e, res, err := berryEntry(k, v)
		if err != nil {
			return nil, err
		}
		if err := lf.add(e); err != nil {
			return nil, err
		}
		if prev, ok := resolutions[res]; ok {
			return nil, fmt.Errorf("line %d: resolution %q is also the resolution of the entry at line %d", k.Line, res, prev)
		}
		resolutions[res] = k.Line
	}
	return lf, nil
}

// checkMetadata checks the "__metadata" entry: the lockfile version must
// be supported.
func checkMetadata(n *yaml.Node) error {
	var version string
	err := eachPair(n, "__metadata", func(key string, line int, v *yaml.Node) error {
		s, err := scalar(v, "__metadata."+key)
		if err != nil {
			return err
		}
		switch key {
		case "version":
			version = s
		case "cacheKey":
		default:
			return fmt.Errorf("line %d: unknown __metadata field %q", line, key)
		}
		return nil
	})
	if err != nil {
		return err
	}
	v, err := strconv.Atoi(version)
	if err != nil || v < minBerryVersion || v > maxBerryVersion || strconv.Itoa(v) != version {
		return fmt.Errorf("line %d: unsupported Yarn lockfile version %q (supported: %d to %d)", n.Line, version, minBerryVersion, maxBerryVersion)
	}
	return nil
}

// berryEntry interprets one entry of a Yarn 2 lockfile. It returns the
// resolution as well, which must be unique.
func berryEntry(k, v *yaml.Node) (*entry, string, error) {
	e := &entry{line: k.Line}
	for _, d := range strings.Split(k.Value, ", ") {
		if _, _, err := splitDescriptor(d); err != nil {
			return nil, "", fmt.Errorf("line %d: %w", k.Line, err)
		}
		e.descriptors = append(e.descriptors, d)
	}
	var (
		resolution, linkType string
		optional             = make(map[string]bool)
	)
	err := eachPair(v, fmt.Sprintf("entry %q", k.Value), func(key string, line int, f *yaml.Node) error {
		if !berryFields[key] {
			return fmt.Errorf("line %d: unknown field %q", line, key)
		}
		var err error
		switch key {
		case "version":
			e.version, err = scalar(f, key)
		case "resolution":
			resolution, err = scalar(f, key)
		case "checksum":
			e.integrity, err = scalar(f, key)
		case "linkType":
			linkType, err = scalar(f, key)
			if err == nil && linkType != "hard" && linkType != "soft" {
				err = fmt.Errorf("line %d: unknown linkType %q", line, linkType)
			}
		case "conditions":
			_, err = scalar(f, key)
			e.conditional = true
		case "languageName":
			_, err = scalar(f, key)
		case "dependencies":
			err = stringMap(f, key, func(name string, line int, rng string) error {
				if err := checkDepName(fmt.Sprintf("line %d", line), name); err != nil {
					return err
				}
				e.deps = append(e.deps, dep{name: name, rng: rng, scope: domain.ScopeProd, line: line})
				return nil
			})
		case "peerDependencies", "bin":
			err = stringMap(f, key, func(string, int, string) error { return nil })
		case "dependenciesMeta":
			err = eachPair(f, key, func(name string, _ int, m *yaml.Node) error {
				opt, err := metaFlags(m, fmt.Sprintf("%s[%q]", key, name))
				if err != nil {
					return err
				}
				if n, _, err := splitDescriptor(name); err == nil {
					name = n // "name@version" applies to that version only
				}
				if opt {
					optional[name] = true
				}
				return nil
			})
		case "peerDependenciesMeta":
			err = eachPair(f, key, func(name string, _ int, m *yaml.Node) error {
				_, err := metaFlags(m, fmt.Sprintf("%s[%q]", key, name))
				return err
			})
		}
		return err
	})
	if err != nil {
		return nil, "", err
	}
	if e.version == "" {
		return nil, "", fmt.Errorf("line %d: entry %q has no version", k.Line, k.Value)
	}
	if resolution == "" {
		return nil, "", fmt.Errorf("line %d: entry %q has no resolution", k.Line, k.Value)
	}
	for i, d := range e.deps {
		if optional[d.name] {
			e.deps[i].scope = domain.ScopeOptional
		}
	}
	e.resolved = resolution
	if err := berryIdentity(e, resolution); err != nil {
		return nil, "", fmt.Errorf("line %d: %w", k.Line, err)
	}
	return e, resolution, nil
}

// metaFlags reads a dependenciesMeta or peerDependenciesMeta value: a
// mapping of boolean flags. It returns the "optional" flag.
func metaFlags(n *yaml.Node, what string) (optional bool, err error) {
	err = eachPair(n, what, func(key string, line int, v *yaml.Node) error {
		b, err := boolean(v, fmt.Sprintf("%s.%s", what, key))
		if err != nil {
			return err
		}
		switch key {
		case "optional":
			optional = b
		case "built", "unplugged":
		default:
			return fmt.Errorf("line %d: unknown field %q in %s", line, key, what)
		}
		return nil
	})
	return optional, err
}

// berryIdentity derives the package name, the kind and, for workspaces,
// the directory of an entry from its resolution, a locator
// "name@protocol:reference".
func berryIdentity(e *entry, resolution string) error {
	name, ref, err := splitDescriptor(resolution)
	if err != nil {
		return fmt.Errorf("resolution: %w", err)
	}
	e.name = name
	protocol, rest, _ := strings.Cut(ref, ":")
	switch protocol {
	case "workspace":
		dir, err := cleanRelative(rest)
		if err != nil {
			return fmt.Errorf("resolution %q: %w", resolution, err)
		}
		e.kind, e.wsPath = kindWorkspace, dir
	case "portal", "link":
		e.kind = kindLocal
	case "file":
		p, _, _ := strings.Cut(rest, "::")
		p, _, _ = strings.Cut(p, "#")
		if !npm.TarballPath(p) {
			e.kind = kindLocal
		}
	case "npm":
		// Packages of some registries carry the archive URL as a
		// parameter: "name@npm:1.0.0::__archiveUrl=...".
		rest, _, _ = strings.Cut(rest, "::")
		if !npm.ExactVersion(rest) {
			return fmt.Errorf("resolution %q has no exact version", resolution)
		}
		// Yarn fetches and verifies the version in the resolution. The
		// version field is a copy that it neither compares nor corrects,
		// so the two can differ after a merge of the lockfile.
		e.version = rest
	case "patch":
		name, version := patchedPackage(rest)
		if name != "" {
			e.name = name
		}
		if version != "" {
			e.version = version // as for "npm:"
		}
	}
	return nil
}

// patchedPackage returns the package that a "patch:" reference changes:
// "inner#patchfile::params", with the inner locator URL-encoded, which may
// be a patch itself. version is empty unless the package comes from the
// registry with an exact version.
func patchedPackage(ref string) (name, version string) {
	for {
		inner, _, _ := strings.Cut(ref, "#")
		dec, err := url.PathUnescape(inner)
		if err != nil {
			return name, ""
		}
		n, r, err := splitDescriptor(dec)
		if err != nil {
			return name, ""
		}
		name = n
		if next, ok := strings.CutPrefix(r, "patch:"); ok {
			ref = next // shorter every time
			continue
		}
		// Early releases of Yarn 2 left out the "npm:".
		v, _, _ := strings.Cut(strings.TrimPrefix(r, "npm:"), "::")
		if !npm.ExactVersion(v) {
			return name, ""
		}
		return name, v
	}
}

// cleanRelative checks that a workspace directory is a clean relative
// path inside the project.
func cleanRelative(p string) (string, error) {
	c := path.Clean(p)
	if p == "" || path.IsAbs(c) || c == ".." || strings.HasPrefix(c, "../") || strings.Contains(p, "\\") {
		return "", fmt.Errorf("invalid workspace directory %q", p)
	}
	return c, nil
}

// berryWorkspaces returns the first-party directories of a Yarn 2
// lockfile from its resolution lines, without decoding the whole
// document: the npm adapter asks for them once for every package.json of
// a workspace. They are the "workspace:" directories and the local
// directories of "portal:", "link:" and "file:" resolutions, which are
// relative to the workspace named by their "locator" parameter.
func berryWorkspaces(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), maxLockfileSize)
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "  resolution: ")
		if !ok {
			continue
		}
		rest = strings.TrimSuffix(rest, "\r")
		if strings.HasPrefix(rest, `"`) {
			var s string
			if json.Unmarshal([]byte(rest), &s) != nil {
				return nil
			}
			rest = s
		}
		_, ref, err := splitDescriptor(rest)
		if err != nil {
			continue
		}
		if d, ok := localDir(ref); ok && d != "." {
			out = append(out, d)
		}
	}
	if sc.Err() != nil {
		return nil
	}
	return out
}

// localDir returns the directory, relative to the project, of a
// "workspace:" reference or of a "portal:", "link:" or "file:" directory
// reference bound to a workspace.
func localDir(ref string) (string, bool) {
	if dir, ok := strings.CutPrefix(ref, "workspace:"); ok {
		c, err := cleanRelative(dir)
		return c, err == nil
	}
	protocol, rest, _ := strings.Cut(ref, ":")
	if protocol != "portal" && protocol != "link" && protocol != "file" {
		return "", false
	}
	rel, params, _ := strings.Cut(rest, "::")
	rel, _, _ = strings.Cut(rel, "#")
	if protocol == "file" && npm.TarballPath(rel) {
		return "", false
	}
	q, err := url.ParseQuery(params)
	if err != nil {
		return "", false
	}
	_, wsRef, err := splitDescriptor(q.Get("locator"))
	if err != nil {
		return "", false
	}
	base, ok := strings.CutPrefix(wsRef, "workspace:")
	if !ok {
		return "", false
	}
	c, err := cleanRelative(path.Join(base, rel))
	return c, err == nil
}

// loadDocument decodes the YAML document of a lockfile and checks it
// against the subset of YAML that Yarn writes. Yarn never writes anchors,
// aliases, explicit tags, merge keys or duplicate keys, so they are
// rejected: aliases would allow exponential expansion and duplicate keys
// leave the meaning of the file open.
func loadDocument(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("lockfile is empty")
		}
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	if err := checkNode(&doc, 0); err != nil {
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("lockfile has more than one YAML document")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: a lockfile must be a mapping", doc.Line)
	}
	return doc.Content[0], nil
}

// checkNode rejects the YAML features Yarn does not write.
func checkNode(n *yaml.Node, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("line %d: YAML is nested deeper than %d levels", n.Line, maxDepth)
	}
	switch {
	case n.Kind == yaml.AliasNode || n.Alias != nil:
		return fmt.Errorf("line %d: YAML aliases are not allowed in a lockfile", n.Line)
	case n.Anchor != "":
		return fmt.Errorf("line %d: YAML anchors are not allowed in a lockfile", n.Line)
	case n.Style&yaml.TaggedStyle != 0:
		return fmt.Errorf("line %d: explicit YAML tags are not allowed in a lockfile", n.Line)
	}
	if n.Kind == yaml.MappingNode {
		if len(n.Content)%2 != 0 {
			return fmt.Errorf("line %d: malformed mapping", n.Line)
		}
		seen := make(map[string]int, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: mapping keys must be plain values", k.Line)
			}
			if k.Tag == "!!merge" {
				return fmt.Errorf("line %d: YAML merge keys are not allowed in a lockfile", k.Line)
			}
			if prev, ok := seen[k.Value]; ok {
				return fmt.Errorf("line %d: duplicate key %q (first at line %d)", k.Line, k.Value, prev)
			}
			seen[k.Value] = k.Line
		}
	}
	for _, c := range n.Content {
		if err := checkNode(c, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// eachPair calls fn for every key and value of a mapping, in document
// order. what names the mapping in errors.
func eachPair(n *yaml.Node, what string, fn func(key string, line int, val *yaml.Node) error) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: %s must be a mapping", n.Line, what)
	}
	for i := 0; i < len(n.Content); i += 2 {
		if err := fn(n.Content[i].Value, n.Content[i].Line, n.Content[i+1]); err != nil {
			return err
		}
	}
	return nil
}

// scalar returns the text of a scalar value. Null and empty values are
// not strings.
func scalar(n *yaml.Node, what string) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag == "!!null" || n.Value == "" {
		return "", fmt.Errorf("line %d: %s must be a non-empty string", n.Line, what)
	}
	return n.Value, nil
}

// boolean returns the value of a YAML boolean.
func boolean(n *yaml.Node, what string) (bool, error) {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!bool" {
		switch n.Value {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, fmt.Errorf("line %d: %s must be true or false", n.Line, what)
}

// stringMap reads a mapping of names to strings, such as the
// dependencies of an entry.
func stringMap(n *yaml.Node, what string, fn func(key string, line int, val string) error) error {
	return eachPair(n, what, func(key string, line int, v *yaml.Node) error {
		s, err := scalar(v, fmt.Sprintf("%s[%q]", what, key))
		if err != nil {
			return err
		}
		return fn(key, line, s)
	})
}
