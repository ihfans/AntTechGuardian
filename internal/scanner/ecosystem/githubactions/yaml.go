// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"
)

// maxDepth bounds the nesting of a file.
const maxDepth = 64

// Tags of the YAML core schema. GitHub defines no tags of its own.
var allowedTags = map[string]bool{
	"!!str": true, "!!int": true, "!!float": true, "!!bool": true, "!!null": true,
	"!!map": true, "!!seq": true, "!!timestamp": true, "!!binary": true,
}

// load decodes a file that holds one YAML document and returns its root, or
// nil when the file has no content. Aliases are kept as they are and
// followed where a value is read, so nothing is expanded.
func load(data []byte) (*yaml.Node, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("file contains NUL bytes; it is not a UTF-8 text file")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root *yaml.Node
	for first := true; ; first = false {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return root, nil
		}
		if err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
		if len(doc.Content) != 1 || isNull(doc.Content[0]) {
			continue
		}
		if !first {
			return nil, fmt.Errorf("line %d: the file holds more than one YAML document", doc.Content[0].Line)
		}
		root = doc.Content[0]
		if err := checkNode(root, 0); err != nil {
			return nil, err
		}
	}
}

// checkNode rejects YAML whose meaning is open or that GitHub refuses:
// duplicate keys, merge keys, keys that are not plain values and custom
// tags. It does not follow aliases.
func checkNode(n *yaml.Node, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("line %d: YAML is nested deeper than %d levels", n.Line, maxDepth)
	}
	if n.Kind == yaml.MappingNode {
		if len(n.Content)%2 != 0 {
			return fmt.Errorf("line %d: malformed mapping", n.Line)
		}
		seen := make(map[string]int, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Tag == "!!merge" {
				return fmt.Errorf("line %d: GitHub Actions does not support YAML merge keys", k.Line)
			}
			if k.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: mapping keys must be plain values", k.Line)
			}
			if prev, ok := seen[k.Value]; ok {
				return fmt.Errorf("line %d: duplicate key %q (first at line %d)", k.Line, k.Value, prev)
			}
			seen[k.Value] = k.Line
		}
	}
	if n.Kind != yaml.AliasNode && n.Tag != "" && !allowedTags[n.Tag] {
		return fmt.Errorf("line %d: YAML tag %q is not allowed", n.Line, n.Tag)
	}
	for _, c := range n.Content {
		if err := checkNode(c, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// deref returns the node an alias stands for. An anchor cannot be set on an
// alias, so one step is enough.
func deref(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return n.Alias
	}
	return n
}

func isNull(n *yaml.Node) bool {
	n = deref(n)
	return n.Kind == yaml.ScalarNode && n.Tag == "!!null"
}

// entry is one key of a mapping with its value, aliases not followed.
type entry struct{ key, val *yaml.Node }

// lookup returns the entries of the mapping n with the given keys, in the
// order of keys; an absent key gives a zero entry. GitHub's keys are case
// sensitive and it refuses unknown ones, so a key that differs only in
// letter case is an error instead of being ignored.
func lookup(n *yaml.Node, keys ...string) ([]entry, error) {
	out := make([]entry, len(keys))
	for i := 0; i < len(n.Content); i += 2 {
		for j, key := range keys {
			switch k := n.Content[i]; {
			case k.Value == key:
				out[j] = entry{k, n.Content[i+1]}
			case strings.EqualFold(k.Value, key):
				return nil, fmt.Errorf("line %d: key %q must be written %q", k.Line, k.Value, key)
			}
		}
	}
	return out, nil
}

// mapping returns the mapping n stands for, or nil for a null value. what
// names it in errors.
func mapping(n *yaml.Node, what string) (*yaml.Node, error) {
	if isNull(n) {
		return nil, nil
	}
	m := deref(n)
	if m.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: %s must be a mapping", n.Line, what)
	}
	return m, nil
}
