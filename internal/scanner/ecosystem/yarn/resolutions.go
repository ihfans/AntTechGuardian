// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"fmt"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// override is one entry of the "resolutions" field of the project's
// package.json, which Yarn 2 and later apply to every dependency before
// resolving it, without recording the change in the dependencies of the
// lockfile entries: "pattern": "spec" replaces the range of the
// dependencies the pattern matches. A pattern is "name", "name@range",
// "parent/name" or "parent@range/name" (scoped names included); the
// legacy "**/" prefix of Yarn 1 matches any parent.
type override struct {
	fromName, fromRange string
	name, rng           string
	spec                string
}

// parseOverride parses one "resolutions" entry.
func parseOverride(pattern, spec string) (override, error) {
	o := override{spec: spec}
	s := strings.TrimPrefix(pattern, "**/")
	name, rng, rest, ok := parseSpecification(s)
	if ok && rest != "" {
		o.fromName, o.fromRange = name, rng
		name, rng, rest, ok = parseSpecification(strings.TrimPrefix(rest, "/"))
	}
	if !ok || rest != "" || spec == "" {
		return override{}, fmt.Errorf("invalid resolution %q", pattern)
	}
	if err := npm.CheckName(name); err != nil {
		return override{}, fmt.Errorf("resolution %q: %w", pattern, err)
	}
	o.name, o.rng = name, rng
	return o, nil
}

// parseSpecification reads "name" or "name@range" at the start of s, up
// to the next "/" that does not belong to a scoped name.
func parseSpecification(s string) (name, rng, rest string, ok bool) {
	i := 0
	if strings.HasPrefix(s, "@") {
		j := strings.IndexByte(s, '/')
		if j < 2 {
			return "", "", "", false
		}
		i = j + 1
	}
	k := i
	for k < len(s) && s[k] != '/' && s[k] != '@' {
		k++
	}
	if k == i {
		return "", "", "", false
	}
	name = s[:k]
	if k < len(s) && s[k] == '@' {
		end := strings.IndexByte(s[k+1:], '/')
		if end < 0 {
			end = len(s) - k - 1
		}
		rng = s[k+1 : k+1+end]
		if rng == "" {
			return "", "", "", false
		}
		k += 1 + end
	}
	return name, rng, s[k:], true
}

// normalizeRange adds the default "npm:" protocol to a range without
// protocol, as Yarn does before comparing descriptors.
func normalizeRange(rng string) string {
	if hasProtocol(rng) {
		return rng
	}
	return "npm:" + rng
}

// applies reports whether the override replaces the dependency d of the
// entry from (a package or a workspace).
func (o override) applies(from *entry, d dep) bool {
	if o.name != d.name {
		return false
	}
	if o.rng != "" && normalizeRange(o.rng) != normalizeRange(d.rng) {
		return false
	}
	if o.fromName != "" {
		locName, ref, err := splitDescriptor(from.resolved)
		if err != nil || locName != o.fromName {
			return false
		}
		if o.fromRange != "" && normalizeRange(o.fromRange) != ref {
			return false
		}
	}
	return true
}
