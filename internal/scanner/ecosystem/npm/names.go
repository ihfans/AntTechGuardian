// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/package-url/packageurl-go"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/version/npm"
)

// maxNameLength is npm's limit on package names (214), with some slack for
// legacy names; anything longer is not a package name.
const maxNameLength = 256

// checkName validates an npm package name as found in a lockfile or
// manifest: "name" or "@scope/name", without white space, control
// characters or path tricks. Legacy names with upper case letters are
// accepted because the registry still serves them.
func checkName(name string) error {
	if name == "" {
		return fmt.Errorf("empty package name")
	}
	if len(name) > maxNameLength || !utf8.ValidString(name) {
		return fmt.Errorf("invalid package name %q", name)
	}
	for _, r := range name {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' {
			return fmt.Errorf("invalid package name %q", name)
		}
	}
	scope, base := splitName(name)
	if strings.HasPrefix(name, "@") {
		if scope == "" || base == "" {
			return fmt.Errorf("invalid scoped package name %q", name)
		}
	}
	if strings.Contains(base, "/") || base == "." || base == ".." {
		return fmt.Errorf("invalid package name %q", name)
	}
	if scope == "@" || scope == "@." || scope == "@.." {
		return fmt.Errorf("invalid scoped package name %q", name)
	}
	return nil
}

// splitName splits "@scope/name" into "@scope" and "name". Unscoped names
// return an empty scope.
func splitName(name string) (scope, base string) {
	if !strings.HasPrefix(name, "@") {
		return "", name
	}
	scope, base, ok := strings.Cut(name, "/")
	if !ok {
		return "", ""
	}
	return scope, base
}

// purlFor returns the canonical Package URL of an npm package: the scope,
// with its "@", is the namespace, which the PURL encoding writes as "%40".
// npm names are case sensitive in the PURL specification.
func purlFor(name, version string) (string, error) {
	scope, base := splitName(name)
	p := packageurl.NewPackageURL(packageurl.TypeNPM, scope, base, version, nil, "")
	if err := p.Normalize(); err != nil {
		return "", fmt.Errorf("package %q: %w", name, err)
	}
	return p.ToString(), nil
}

// withoutSecrets removes user information and the query string from a
// version that is a URL, so that tokens embedded in it never reach a
// report. The user "git" of an SSH URL is not a secret and stays. The
// fragment stays too: it names the commit or branch.
func withoutSecrets(version string) string {
	version = registryurl.HideMisplacedCredentials(version)
	i := strings.Index(version, "://")
	if i < 0 {
		return version
	}
	head, rest := version[:i+3], version[i+3:]
	fragment := ""
	if j := strings.IndexByte(rest, '#'); j >= 0 {
		rest, fragment = rest[:j], rest[j:]
	}
	rest, _, _ = strings.Cut(rest, "?")
	end := strings.IndexByte(rest, '/')
	if end < 0 {
		end = len(rest)
	}
	if at := strings.LastIndexByte(rest[:end], '@'); at >= 0 && rest[:at] != "git" {
		rest = rest[at+1:]
	}
	return head + rest + fragment
}

// newPackage builds a validated npm package located at loc. A
// version that is a URL is stored without credentials.
func newPackage(name, version string, scope domain.Scope, loc domain.Location) (*domain.Package, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	if version == "" {
		return nil, fmt.Errorf("package %q has no version", name)
	}
	version = withoutSecrets(version)
	purl, err := purlFor(name, version)
	if err != nil {
		return nil, err
	}
	p, err := domain.NewPackage(purl, name, scope, domain.RelationshipUnknown, loc)
	if err != nil {
		return nil, fmt.Errorf("package %q: %w", name, err)
	}
	return p, nil
}

// exactVersion reports whether v is an exact npm version (not a range,
// tag or URL).
func exactVersion(v string) bool {
	_, err := npm.ParseVersion(v, false)
	return err == nil
}

// parseAlias splits an alias specifier "npm:name@spec" into the real
// package name and the spec. ok is false when s is not an alias.
func parseAlias(s string) (name, spec string, ok bool, err error) {
	rest, ok := strings.CutPrefix(s, "npm:")
	if !ok {
		return "", "", false, nil
	}
	// The separating "@" is the last one that is not the scope prefix.
	i := strings.LastIndex(rest, "@")
	if i <= 0 {
		name, spec = rest, ""
	} else {
		name, spec = rest[:i], rest[i+1:]
	}
	if err := checkName(name); err != nil {
		return "", "", true, fmt.Errorf("alias %q: %w", s, err)
	}
	return name, spec, true, nil
}

// flagScope maps npm's package flags to a scope. devOptional means the
// package is optional in production and required in development, so the
// more important optional scope is used.
func flagScope(dev, optional, devOptional, peer bool) domain.Scope {
	switch {
	case devOptional, dev && optional:
		return domain.ScopeOptional
	case dev:
		return domain.ScopeDev
	case optional:
		return domain.ScopeOptional
	case peer:
		return domain.ScopePeer
	}
	return domain.ScopeProd
}

// weaker returns the less important of two scopes: a dependency declared
// as prod by a first-party package that is itself only used in
// development is a development dependency of the project.
func weaker(a, b domain.Scope) domain.Scope {
	if rank(a) <= rank(b) {
		return a
	}
	return b
}

func rank(s domain.Scope) int {
	switch s {
	case domain.ScopeDev:
		return 1
	case domain.ScopePeer:
		return 2
	case domain.ScopeOptional:
		return 3
	}
	return 4
}

// localSpec reports whether a dependency spec in a manifest points at a
// directory of the project itself (a first-party package) rather than at a
// third-party package.
func localSpec(spec string) bool {
	switch {
	case strings.HasPrefix(spec, "link:"), strings.HasPrefix(spec, "workspace:"):
		return true
	case strings.HasPrefix(spec, "file:"):
		return !tarballPath(strings.TrimPrefix(spec, "file:"))
	}
	return false
}

// tarballPath reports whether a local path names a package tarball.
func tarballPath(p string) bool {
	p = strings.ToLower(p)
	return strings.HasSuffix(p, ".tgz") || strings.HasSuffix(p, ".tar.gz") || strings.HasSuffix(p, ".tar")
}
