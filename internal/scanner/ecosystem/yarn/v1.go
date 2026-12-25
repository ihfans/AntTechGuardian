// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// v1Header is the comment Yarn 1 writes at the top of every lockfile.
const v1Header = "# yarn lockfile v1"

// maxV1Level bounds the nesting of a Yarn 1 lockfile. Entries nest two
// levels deep (entry, field, dependency); the rarely written
// "prebuiltVariants" and "permissions" fields one more.
const maxV1Level = 3

// v1Node is one line of a Yarn 1 lockfile: a block ("keys:") with
// children, or a key with a value ("key value").
type v1Node struct {
	line     int
	keys     []string
	value    string
	isBlock  bool
	children []*v1Node
}

// parseV1 parses a Yarn 1 lockfile. The format is not YAML: every line is
// either "key value" or a comma-separated list of keys followed by ":",
// which opens a block indented by two more spaces. Keys and values are
// bare words or JSON strings.
func parseV1(ctx context.Context, data []byte) (*lockfile, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("lockfile is not valid UTF-8")
	}
	roots, header, err := v1Tree(ctx, data)
	if err != nil {
		return nil, err
	}
	if !header {
		return nil, fmt.Errorf("not a Yarn lockfile: missing %q or a __metadata entry", v1Header)
	}
	lf := newLockfile(false)
	for i, n := range roots {
		if i%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		e, err := v1Entry(n)
		if err != nil {
			return nil, err
		}
		if err := lf.add(e); err != nil {
			return nil, err
		}
	}
	return lf, nil
}

// v1Tree splits a Yarn 1 lockfile into its top-level nodes. header
// reports whether the Yarn 1 header comment was found.
func v1Tree(ctx context.Context, data []byte) (roots []*v1Node, header bool, err error) {
	// stack[i] is the open block at level i.
	var stack []*v1Node
	lineNo := 0
	for len(data) > 0 {
		lineNo++
		if lineNo%(checkEvery*8) == 0 {
			if err := ctx.Err(); err != nil {
				return nil, false, err
			}
		}
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		rest := line[indent:]
		if len(rest) == 0 {
			continue
		}
		if rest[0] == '#' {
			if indent == 0 && string(rest) == v1Header && len(roots) == 0 {
				header = true
			}
			continue
		}
		if rest[0] == '\t' || bytes.ContainsAny(rest, "\t\r") {
			return nil, false, fmt.Errorf("line %d: tabs and carriage returns are not allowed", lineNo)
		}
		if indent%2 != 0 {
			return nil, false, fmt.Errorf("line %d: indentation must be a multiple of two spaces", lineNo)
		}
		level := indent / 2
		if level > maxV1Level {
			return nil, false, fmt.Errorf("line %d: nested deeper than %d levels", lineNo, maxV1Level)
		}
		if level > len(stack) {
			return nil, false, fmt.Errorf("line %d: unexpected indentation", lineNo)
		}
		stack = stack[:level]
		n, err := v1Line(rest, lineNo)
		if err != nil {
			return nil, false, err
		}
		if level == 0 {
			roots = append(roots, n)
		} else {
			parent := stack[level-1]
			parent.children = append(parent.children, n)
		}
		if n.isBlock {
			stack = append(stack, n)
		}
	}
	return roots, header, nil
}

// v1Line parses the text of one line after its indentation.
func v1Line(s []byte, lineNo int) (*v1Node, error) {
	n := &v1Node{line: lineNo}
	for {
		tok, rest, err := v1Token(s)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		n.keys = append(n.keys, tok)
		s = rest
		switch {
		case len(s) == 0:
			return nil, fmt.Errorf("line %d: key %q has no value", lineNo, tok)
		case s[0] == ':':
			if len(s) != 1 {
				return nil, fmt.Errorf("line %d: unexpected text after %q", lineNo, string(s))
			}
			n.isBlock = true
			return n, nil
		case bytes.HasPrefix(s, []byte(", ")):
			s = s[2:]
			continue
		case s[0] == ' ' && len(n.keys) == 1:
			val, rest, err := v1Token(s[1:])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if len(rest) != 0 {
				return nil, fmt.Errorf("line %d: unexpected text after the value of %q", lineNo, tok)
			}
			n.value = val
			return n, nil
		default:
			return nil, fmt.Errorf("line %d: malformed line", lineNo)
		}
	}
}

// v1Token reads one key or value: a JSON string, or a bare word that
// starts with a letter, "/", "." or "-" and runs up to a colon, comma or
// space, as Yarn's tokenizer reads them. Numbers and other bare words are
// not written by Yarn for the fields the adapter reads, so they are
// rejected.
func v1Token(s []byte) (tok string, rest []byte, err error) {
	if len(s) == 0 {
		return "", nil, errors.New("missing key or value")
	}
	if s[0] == '"' {
		end := 1
		for ; end < len(s); end++ {
			if s[end] == '\\' {
				end++
				continue
			}
			if s[end] == '"' {
				break
			}
		}
		if end >= len(s) {
			return "", nil, errors.New("unterminated string")
		}
		if err := json.Unmarshal(s[:end+1], &tok); err != nil {
			return "", nil, fmt.Errorf("invalid string %s", s[:end+1])
		}
		return tok, s[end+1:], nil
	}
	if c := s[0]; !bareStart(c) {
		return "", nil, fmt.Errorf("unexpected character %q", c)
	}
	end := bytes.IndexAny(s, ": ,")
	if end < 0 {
		end = len(s)
	}
	return string(s[:end]), s[end:], nil
}

// bareStart reports whether c may start a bare word.
func bareStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '/' || c == '.' || c == '-'
}

// v1Fields lists the fields of a Yarn 1 entry. Yarn writes "name" when
// the package name differs from the name in the key, "uid" and
// "registry" in rare cases, and "permissions" and "prebuiltVariants"
// for a few packages; none of them hold dependencies.
var v1Fields = map[string]bool{
	"name": true, "version": true, "uid": true, "resolved": true, "integrity": true, "registry": true,
	"dependencies": true, "optionalDependencies": true, "permissions": true, "prebuiltVariants": true,
}

// v1Entry interprets one top-level block of a Yarn 1 lockfile.
func v1Entry(n *v1Node) (*entry, error) {
	if !n.isBlock {
		return nil, fmt.Errorf("line %d: unexpected top-level value %q", n.line, n.keys[0])
	}
	e := &entry{line: n.line, descriptors: n.keys}
	var nameField string
	seen := make(map[string]bool)
	var hasVersion bool
	optional := make(map[string]bool)
	for _, f := range n.children {
		key := f.keys[0]
		if len(f.keys) != 1 {
			return nil, fmt.Errorf("line %d: a field has one key", f.line)
		}
		if !v1Fields[key] {
			return nil, fmt.Errorf("line %d: unknown field %q", f.line, key)
		}
		if seen[key] {
			return nil, fmt.Errorf("line %d: duplicate field %q", f.line, key)
		}
		seen[key] = true
		switch key {
		case "dependencies", "optionalDependencies", "permissions", "prebuiltVariants":
			if !f.isBlock {
				return nil, fmt.Errorf("line %d: %s must be a block", f.line, key)
			}
		default:
			if f.isBlock {
				return nil, fmt.Errorf("line %d: %s must be a value", f.line, key)
			}
		}
		switch key {
		case "name":
			nameField = f.value
		case "version":
			e.version, hasVersion = f.value, true
		case "resolved":
			e.resolved = f.value
		case "integrity":
			e.integrity = f.value
		case "dependencies", "optionalDependencies":
			scope := domain.ScopeProd
			if key == "optionalDependencies" {
				scope = domain.ScopeOptional
			}
			names := make(map[string]bool)
			for _, d := range f.children {
				if d.isBlock || len(d.keys) != 1 {
					return nil, fmt.Errorf("line %d: a dependency is a name and a range", d.line)
				}
				if names[d.keys[0]] {
					return nil, fmt.Errorf("line %d: duplicate dependency %q", d.line, d.keys[0])
				}
				names[d.keys[0]] = true
				if err := checkDepName(fmt.Sprintf("line %d", d.line), d.keys[0]); err != nil {
					return nil, err
				}
				if scope == domain.ScopeOptional {
					optional[d.keys[0]] = true
				}
				e.deps = append(e.deps, dep{name: d.keys[0], rng: d.value, scope: scope, line: d.line})
			}
		}
	}
	if !hasVersion || e.version == "" {
		return nil, fmt.Errorf("line %d: entry %q has no version", n.line, strings.Join(n.keys, ", "))
	}
	// A name listed in both groups is optional, as in package.json.
	deps := e.deps[:0]
	for _, d := range e.deps {
		if d.scope == domain.ScopeProd && optional[d.name] {
			continue
		}
		deps = append(deps, d)
	}
	e.deps = deps
	return e, v1Identity(e, nameField)
}

// v1Identity derives the real package name and the kind of an entry from
// its keys: an alias key ("x@npm:real@^1") names the real package, a key
// with a "file:" directory or "link:" range a local directory.
//
// Yarn joins the keys that resolved to the same file in one entry, so an
// alias and the package it stands for share one. Its "name" field is the
// name the first of them is installed under, which may be the alias, so
// it never overrides a name that a registry key states. It only counts for
// entries with nothing but URLs, repositories and paths as ranges. Keys
// that name different packages are left to [builder.splitEntries].
func v1Identity(e *entry, nameField string) error {
	if nameField != "" {
		if err := checkDepName(fmt.Sprintf("line %d: name", e.line), nameField); err != nil {
			return err
		}
	}
	// registry are the distinct names that registry keys state, other the
	// names given to the remaining keys.
	var registry, other []string
	declared := make([]string, len(e.descriptors))
	local, remote := 0, 0
	for i, d := range e.descriptors {
		name, rng, err := splitDescriptor(d)
		if err != nil {
			return fmt.Errorf("line %d: %w", e.line, err)
		}
		real, _, isAlias, err := npm.ParseAlias(rng)
		if err != nil {
			return fmt.Errorf("line %d: %w", e.line, err)
		}
		names := &other
		if isAlias {
			name = real
		}
		if isAlias || registryRange(rng) {
			names = &registry
		}
		declared[i] = name
		if !slices.Contains(*names, name) {
			*names = append(*names, name)
		}
		if strings.HasPrefix(rng, "link:") || strings.HasPrefix(rng, "file:") && !npm.TarballPath(strings.TrimPrefix(rng, "file:")) {
			local++
		} else {
			remote++
		}
	}
	if local > 0 && remote > 0 {
		return fmt.Errorf("line %d: the keys of the entry mix local directories and packages", e.line)
	}
	if local > 0 {
		e.kind = kindLocal
	}
	switch {
	case len(registry) > 0:
		e.name = registry[0]
		if len(registry) > 1 {
			e.declared = declared
		}
	case nameField != "":
		e.name = nameField
	case len(other) > 1:
		return fmt.Errorf("line %d: the keys of the entry name different packages (%q and %q)", e.line, other[0], other[1])
	default:
		e.name = other[0]
	}
	return nil
}

// registryRange reports whether Yarn 1 looks the range up in the registry
// under the name in the key: a version, a semver range or a tag. All other
// ranges (URLs, "user/repo", paths) hold a colon or a slash.
func registryRange(rng string) bool { return !strings.ContainsAny(rng, ":/") }
