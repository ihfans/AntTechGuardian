// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// pnpm can install the JavaScript runtime of a project. The lockfile then has
// an entry such as "node@runtime:24.1.0" whose resolution has the type
// "variations": one archive for each platform. The archives do not come from
// the npm registry, and an npm package called "node" is something else, so
// the entry is not a package of the graph. It is reported as a dependency
// that is not checked.

// runtimeNames are the runtimes that pnpm installs.
var runtimeNames = []string{"node", "bun", "deno"}

// runtimeVersion returns the name and the version of the runtime that a
// format 9 package key stands for.
func runtimeVersion(key string) (name, version string, ok bool) {
	name, version, ok = strings.Cut(key, "@runtime:")
	return name, version, ok && slices.Contains(runtimeNames, name) && npm.ExactVersion(version)
}

// variations is a resolution with one archive for each platform.
type variations struct {
	// hosts are the servers of the archives, sorted, with the scheme when it
	// is not https.
	hosts []string
}

// integrityRe matches one Subresource Integrity hash.
var integrityRe = regexp.MustCompile(`^sha(?:1|256|384|512)-[A-Za-z0-9+/]+={0,2}$`)

// parseVariations reads the "variants" of a resolution. Only archives with a
// URL and a hash are known; anything else is an error.
func parseVariations(n *yaml.Node, what string) (*variations, error) {
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		return nil, fmt.Errorf("line %d: %s must be a list with entries", n.Line, what)
	}
	v := &variations{}
	for i, e := range n.Content {
		what := fmt.Sprintf("%s[%d]", what, i)
		var archive, targets bool
		err := eachPair(e, what, func(key string, _ int, f *yaml.Node) error {
			switch key {
			case "resolution":
				archive = true
				host, err := parseArchive(f, what+".resolution")
				v.hosts = append(v.hosts, host)
				return err
			case "targets":
				targets = true
				return checkTargets(f, what+".targets")
			}
			return fmt.Errorf("%s has an unknown field %q", what, key)
		})
		if err != nil {
			return nil, err
		}
		if !archive || !targets {
			return nil, fmt.Errorf("line %d: %s needs a resolution and targets", e.Line, what)
		}
	}
	slices.Sort(v.hosts)
	v.hosts = slices.Compact(v.hosts)
	return v, nil
}

// parseArchive reads the resolution of one platform and returns the server
// of its archive.
func parseArchive(n *yaml.Node, what string) (host string, err error) {
	fields := map[string]string{}
	bin := false
	err = eachPair(n, what, func(key string, _ int, f *yaml.Node) error {
		switch key {
		case "bin": // one path, or paths by command name
			bin = true
			if f.Kind == yaml.MappingNode {
				return stringMap(f, what+".bin", func(string, int, string) error { return nil })
			}
			_, err := scalar(f, what+".bin")
			return err
		case "type", "archive", "url", "integrity", "prefix":
			s, err := scalar(f, what+"."+key)
			fields[key] = s
			return err
		}
		return fmt.Errorf("%s has an unknown field %q", what, key)
	})
	if err != nil {
		return "", err
	}
	if fields["type"] != "binary" {
		return "", fmt.Errorf("%s has an unsupported type %q", what, fields["type"])
	}
	if a := fields["archive"]; a != "tarball" && a != "zip" {
		return "", fmt.Errorf("%s has an unsupported archive %q", what, a)
	}
	if !bin {
		return "", fmt.Errorf("%s has no bin", what)
	}
	if !integrityRe.MatchString(fields["integrity"]) {
		return "", fmt.Errorf("%s has no valid integrity", what)
	}
	u, err := registryurl.Parse(fields["url"])
	if err != nil {
		return "", fmt.Errorf("%s.url: %w", what, err)
	}
	if u.Scheme != "https" {
		return u.Origin(), nil
	}
	return u.HostPort(), nil
}

// checkTargets reads the platforms of one archive.
func checkTargets(n *yaml.Node, what string) error {
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		return fmt.Errorf("line %d: %s must be a list with entries", n.Line, what)
	}
	for i, t := range n.Content {
		what := fmt.Sprintf("%s[%d]", what, i)
		var goos, cpu bool
		err := stringMap(t, what, func(key string, _ int, val string) error {
			switch key {
			case "os":
				goos = val != ""
			case "cpu":
				cpu = val != ""
			case "libc":
			default:
				return fmt.Errorf("%s has an unknown field %q", what, key)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !goos || !cpu {
			return fmt.Errorf("line %d: %s needs an os and a cpu", t.Line, what)
		}
	}
	return nil
}

// addRuntime records the entry of a runtime, which is not a package.
func (b *builder) addRuntime(nd *node) error {
	m := nd.meta
	name, version, ok := runtimeVersion(m.key)
	if b.doc.format != v9 || !ok {
		return fmt.Errorf("line %d: package %q has an unsupported resolution: archives for each platform are only known for a runtime", m.line, m.key)
	}
	if (m.name != "" && m.name != name) || (m.version != "" && m.version != version) {
		return fmt.Errorf("line %d: package %q has a conflicting name or version", m.line, m.key)
	}
	if len(nd.deps) > 0 {
		return fmt.Errorf("line %d: runtime %q has dependencies", nd.line, m.key)
	}
	b.runtimes[nd.depPath] = domain.ScopeUnknown
	return nil
}

// useRuntime records that the project declares the runtime with scope.
func (b *builder) useRuntime(depPath string, scope domain.Scope) {
	if cur := b.runtimes[depPath]; cur == domain.ScopeUnknown || npm.Weaker(cur, scope) == cur {
		b.runtimes[depPath] = scope
	}
}

// maxHosts bounds the servers that the report names for a runtime.
const maxHosts = 5

// runtimeRequirements returns an entry for every runtime, in file order. The
// entries have no name, because the advisories for an npm package of that
// name are not about the runtime, and not the kind of a URL, because the rules
// for the sources of packages do not apply to the servers of runtimes.
func (b *builder) runtimeRequirements() []domain.Requirement {
	var out []domain.Requirement
	for _, p := range b.paths {
		scope, ok := b.runtimes[p]
		if !ok {
			continue
		}
		m := b.doc.nodes[p].meta
		hosts := m.res.variations.hosts
		from := strings.Join(hosts[:min(len(hosts), maxHosts)], ", ")
		if n := len(hosts) - maxHosts; n > 0 {
			from += fmt.Sprintf(" and %d more", n)
		}
		out = append(out, domain.Requirement{
			Ecosystem: domain.EcosystemNPM, Kind: domain.RequirementPath, Scope: scope,
			Source:   m.key + " (runtime from " + from + ", not an npm package: not checked)",
			Location: domain.Location{Path: b.file, Line: m.line},
		})
	}
	return out
}
