// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

const (
	// maxLockfileSize bounds the lockfiles the adapter reads. The YAML
	// node tree takes several times the size of the input in memory, so
	// the bound is lower than the scanner's general file size limit. The
	// lockfiles of large monorepos stay well below it.
	maxLockfileSize = 32 << 20
	// maxDepth bounds the nesting of the YAML documents. pnpm lockfiles
	// nest about six levels deep.
	maxDepth = 24
	// maxDocuments bounds the number of YAML documents in one lockfile.
	// pnpm writes one, or two when it records the dependencies of its own
	// environment (configuration dependencies, the package manager) in a
	// separate document first.
	maxDocuments = 4
)

// loadDocuments decodes every YAML document of a lockfile and checks the
// documents against the subset of YAML that pnpm writes. pnpm never
// writes anchors, aliases, explicit tags, merge keys or duplicate keys, so
// they are rejected: aliases would allow exponential expansion and
// duplicate keys leave the meaning of the file open.
func loadDocuments(data []byte) ([]*yaml.Node, error) {
	if len(data) > maxLockfileSize {
		return nil, fmt.Errorf("lockfile is larger than %d MiB", maxLockfileSize>>20)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []*yaml.Node
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
		if len(docs) == maxDocuments {
			return nil, fmt.Errorf("lockfile has more than %d YAML documents", maxDocuments)
		}
		if err := checkNode(&doc, 0); err != nil {
			return nil, err
		}
		if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
			return nil, fmt.Errorf("line %d: a lockfile document must be a mapping", doc.Line)
		}
		docs = append(docs, doc.Content[0])
	}
	if len(docs) == 0 {
		return nil, errors.New("lockfile is empty")
	}
	return docs, nil
}

// checkNode rejects the YAML features pnpm does not write.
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

// scalar returns the text of a scalar value. Null is not a string.
func scalar(n *yaml.Node, what string) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return "", fmt.Errorf("line %d: %s must be a string", n.Line, what)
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
// dependencies of a package.
func stringMap(n *yaml.Node, what string, fn func(key string, line int, val string) error) error {
	return eachPair(n, what, func(key string, line int, v *yaml.Node) error {
		s, err := scalar(v, fmt.Sprintf("%s[%q]", what, key))
		if err != nil {
			return err
		}
		return fn(key, line, s)
	})
}
