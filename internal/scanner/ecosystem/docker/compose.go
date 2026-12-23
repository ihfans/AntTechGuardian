// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

const (
	// maxComposeDepth bounds the nesting of a Compose file.
	maxComposeDepth = 64
	// maxMergeDepth bounds chains of merge keys (<<: *base where base
	// itself merges another mapping).
	maxMergeDepth = 16
	// maxMergedKeys bounds the keys one mapping can collect through merge
	// keys, so that merges of merges cannot blow up.
	maxMergedKeys = 4096
	// maxServices bounds the services of one Compose file.
	maxServices = 4096
	// maxMergeVisits bounds the mappings visited through merge keys while
	// reading one file, over all lookups.
	maxMergeVisits = 1 << 16
)

// Tags Compose files may carry: the core YAML tags and the two tags of
// the Compose specification that control merging of several files.
var allowedTags = map[string]bool{
	"!!str": true, "!!int": true, "!!float": true, "!!bool": true, "!!null": true,
	"!!map": true, "!!seq": true, "!!merge": true, "!!timestamp": true, "!!binary": true,
	"!reset": true, "!override": true,
}

// parseCompose reads the images of the services of a Compose file.
//
// Compose files use YAML anchors, aliases and merge keys to share service
// settings, so they are supported, but never expanded wholesale: only the
// keys the adapter needs are looked up, each lookup visits a node at most
// once, and the number of keys a merge can contribute is bounded.
// Duplicate keys and unknown tags make the file fail to parse.
func parseCompose(ctx context.Context, data []byte) ([]imageUse, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("file contains NUL bytes; it is not a text file")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("empty Compose file")
		}
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
		return nil, fmt.Errorf("line %d: a Compose file holds one YAML document", extra.Line)
	}
	if err := checkComposeNode(&doc, 0); err != nil {
		return nil, err
	}
	if len(doc.Content) != 1 {
		return nil, errors.New("empty Compose file")
	}
	root, err := deref(doc.Content[0])
	if err != nil {
		return nil, err
	}
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: a Compose file must be a mapping", root.Line)
	}
	budget := maxMergeVisits
	top, err := effectivePairs(root, &budget)
	if err != nil {
		return nil, err
	}
	servicesNode := lookupPair(top, "services")
	if servicesNode == nil || isNull(servicesNode.val) || servicesNode.val.Tag == "!reset" {
		return nil, nil
	}
	services, err := deref(servicesNode.val)
	if err != nil {
		return nil, err
	}
	if services.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: services must be a mapping", services.Line)
	}
	list, err := effectivePairs(services, &budget)
	if err != nil {
		return nil, err
	}
	if len(list) > maxServices {
		return nil, fmt.Errorf("more than %d services", maxServices)
	}
	exp := &expander{lookup: noLookup}
	var uses []imageUse
	for _, svc := range list {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		use, err := serviceImage(svc, exp, &budget)
		if err != nil {
			return nil, err
		}
		if use != nil {
			uses = append(uses, *use)
		}
	}
	return uses, nil
}

// serviceImage returns the image a service pulls, or nil when it builds
// its image from source or names none.
func serviceImage(svc pair, exp *expander, budget *int) (*imageUse, error) {
	if isNull(svc.val) {
		return nil, nil
	}
	body, err := deref(svc.val)
	if err != nil {
		return nil, err
	}
	if body.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: service %q must be a mapping", body.Line, svc.key)
	}
	pairs, err := effectivePairs(body, budget)
	if err != nil {
		return nil, err
	}
	if b := lookupPair(pairs, "build"); b != nil && !isNull(b.val) && b.val.Tag != "!reset" {
		// The service builds its own image; "image" then names the
		// result. Its Dockerfile is scanned on its own.
		return nil, nil
	}
	img := lookupPair(pairs, "image")
	if img == nil || img.val.Tag == "!reset" {
		return nil, nil
	}
	v, err := deref(img.val)
	if err != nil {
		return nil, err
	}
	if v.Kind != yaml.ScalarNode || v.Tag == "!!null" {
		return nil, fmt.Errorf("line %d: image of service %q must be a string", v.Line, svc.key)
	}
	raw := v.Value
	expanded, err := exp.expand(raw)
	if err != nil {
		return nil, fmt.Errorf("line %d: image of service %q: %w", v.Line, svc.key, err)
	}
	if expanded == "" {
		return nil, fmt.Errorf("line %d: image of service %q is empty", v.Line, svc.key)
	}
	if !containsUnknown(expanded) {
		if _, err := parseReference(expanded); err != nil {
			return nil, fmt.Errorf("line %d: image of service %q: %w", v.Line, svc.key, err)
		}
	}
	return &imageUse{raw: raw, expanded: expanded, line: img.line, stage: -1, scope: domain.ScopeProd}, nil
}

// checkComposeNode rejects duplicate keys and unknown tags in the whole
// document, without following aliases.
func checkComposeNode(n *yaml.Node, depth int) error {
	if depth > maxComposeDepth {
		return fmt.Errorf("line %d: YAML is nested deeper than %d levels", n.Line, maxComposeDepth)
	}
	if n.Tag != "" && n.Kind != yaml.DocumentNode && n.Kind != yaml.AliasNode && !allowedTags[n.Tag] {
		return fmt.Errorf("line %d: YAML tag %q is not allowed in a Compose file", n.Line, n.Tag)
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
			if prev, ok := seen[k.Value]; ok {
				return fmt.Errorf("line %d: duplicate key %q (first at line %d)", k.Line, k.Value, prev)
			}
			seen[k.Value] = k.Line
		}
	}
	for _, c := range n.Content {
		if err := checkComposeNode(c, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// deref follows aliases to the anchored node.
func deref(n *yaml.Node) (*yaml.Node, error) {
	for i := 0; n.Kind == yaml.AliasNode; i++ {
		if i > maxMergeDepth || n.Alias == nil {
			return nil, fmt.Errorf("line %d: unresolvable YAML alias", n.Line)
		}
		n = n.Alias
	}
	return n, nil
}

func isNull(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n.Kind == yaml.ScalarNode && n.Tag == "!!null"
}

// pair is one key of a mapping after merge keys are applied.
type pair struct {
	key  string
	line int
	val  *yaml.Node
}

// effectivePairs returns the keys of a mapping with YAML merge keys
// applied: explicit keys win over merged ones, and earlier merged
// mappings win over later ones. budget is decremented for every mapping
// visited; the lookup fails when it runs out.
func effectivePairs(m *yaml.Node, budget *int) ([]pair, error) {
	var out []pair
	index := map[string]bool{}
	visited := map[*yaml.Node]bool{}
	var walk func(m *yaml.Node, depth int) error
	walk = func(m *yaml.Node, depth int) error {
		if depth > maxMergeDepth {
			return fmt.Errorf("line %d: YAML merge keys are nested deeper than %d levels", m.Line, maxMergeDepth)
		}
		if visited[m] {
			return nil
		}
		visited[m] = true
		if *budget--; *budget < 0 {
			return fmt.Errorf("line %d: YAML merge keys expand to more than %d mappings", m.Line, maxMergeVisits)
		}
		var merges []*yaml.Node
		for i := 0; i+1 < len(m.Content); i += 2 {
			k, v := m.Content[i], m.Content[i+1]
			if k.Tag == "!!merge" {
				merges = append(merges, v)
				continue
			}
			if index[k.Value] {
				continue
			}
			index[k.Value] = true
			out = append(out, pair{key: k.Value, line: k.Line, val: v})
			if len(out) > maxMergedKeys {
				return fmt.Errorf("line %d: more than %d keys after merging", m.Line, maxMergedKeys)
			}
		}
		for _, v := range merges {
			src, err := deref(v)
			if err != nil {
				return err
			}
			var sources []*yaml.Node
			switch src.Kind {
			case yaml.MappingNode:
				sources = []*yaml.Node{src}
			case yaml.SequenceNode:
				sources = src.Content
			default:
				return fmt.Errorf("line %d: a YAML merge key needs a mapping or a list of mappings", v.Line)
			}
			for _, s := range sources {
				s, err := deref(s)
				if err != nil {
					return err
				}
				if s.Kind != yaml.MappingNode {
					return fmt.Errorf("line %d: a YAML merge key needs a mapping or a list of mappings", s.Line)
				}
				if err := walk(s, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(m, 0); err != nil {
		return nil, err
	}
	return out, nil
}

func lookupPair(pairs []pair, key string) *pair {
	for i := range pairs {
		if pairs[i].key == key {
			return &pairs[i]
		}
	}
	return nil
}
