// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
)

// The grammar of image references, as implemented by the reference
// package of the CNCF distribution project that Docker, BuildKit and
// Compose use:
//
//	reference := name [ ":" tag ] [ "@" digest ]
//	name      := [ domain "/" ] path-component [ "/" path-component ]*
//	domain    := host [ ":" port ]
const (
	alnum           = `[a-z0-9]+`
	separator       = `(?:[._]|__|[-]+)`
	pathComponent   = alnum + `(?:` + separator + alnum + `)*`
	domainComponent = `(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])`
	domainName      = domainComponent + `(?:\.` + domainComponent + `)*`
	ipv6Address     = `\[(?:[a-fA-F0-9:]+)\]`
	host            = `(?:` + domainName + `|` + ipv6Address + `)`
	domainAndPort   = host + `(?::[0-9]+)?`
)

var (
	domainRe     = regexp.MustCompile(`^` + domainAndPort + `$`)
	pathRe       = regexp.MustCompile(`^` + pathComponent + `(?:/` + pathComponent + `)*$`)
	tagRe        = regexp.MustCompile(`^[\w][\w.-]{0,127}$`)
	identifierRe = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// digestLengths gives the length of the hexadecimal encoding of each
// digest algorithm the OCI image specification registers.
var digestLengths = map[string]int{"sha256": 64, "sha384": 96, "sha512": 128}

const (
	// maxNameLength is the longest fully qualified image name (domain and
	// path) Docker accepts.
	maxNameLength = 255
	// defaultDomain is the registry of names without a domain.
	defaultDomain = "docker.io"
	// legacyDefaultDomain is an older spelling of defaultDomain.
	legacyDefaultDomain = "index.docker.io"
	// officialNamespace holds the official images of Docker Hub.
	officialNamespace = "library"
	// implicitTag is the tag a reference without tag and digest means.
	implicitTag = "latest"
)

// imageRef is a parsed and normalized image reference.
type imageRef struct {
	// Domain is the registry host, with port, as written, for example
	// "docker.io" or "localhost:5000". It is not lower-cased: a first
	// path element with upper-case letters is a registry only because of
	// them.
	Domain string
	// Path is the repository path, for example "library/nginx".
	Path string
	// Tag is the tag as written, empty when the reference names none.
	Tag string
	// Digest is the content digest as written ("sha256:<hex>"), empty
	// when the reference names none.
	Digest string
}

// parseReference parses an image reference the way Docker normalizes it:
// a name without a registry is a Docker Hub image, and a Docker Hub name
// without a namespace is an official image ("nginx" is
// "docker.io/library/nginx"). The tag and digest are kept as written; a
// missing tag is not filled in.
func parseReference(s string) (imageRef, error) {
	var r imageRef
	if s == "" {
		return r, errors.New("empty image reference")
	}
	name := s
	if i := strings.IndexByte(name, '@'); i >= 0 {
		r.Digest = name[i+1:]
		name = name[:i]
		if err := checkDigest(r.Digest); err != nil {
			return imageRef{}, err
		}
	}
	if i := strings.LastIndexByte(name, ':'); i >= 0 && !strings.Contains(name[i+1:], "/") {
		r.Tag = name[i+1:]
		name = name[:i]
		if !tagRe.MatchString(r.Tag) {
			return imageRef{}, fmt.Errorf("invalid tag %q", r.Tag)
		}
	}
	if name == "" {
		return imageRef{}, errors.New("image reference has no name")
	}
	if identifierRe.MatchString(name) {
		return imageRef{}, errors.New("a 64 character hexadecimal string is an image ID, not an image name")
	}
	domain, remainder := defaultDomain, name
	if i := strings.IndexByte(name, '/'); i >= 0 {
		first := name[:i]
		if strings.ContainsAny(first, ".:") || first == "localhost" || strings.ToLower(first) != first {
			domain, remainder = first, name[i+1:]
			if !domainRe.MatchString(domain) {
				return imageRef{}, fmt.Errorf("invalid registry %q", domain)
			}
		}
	}
	if domain == legacyDefaultDomain {
		domain = defaultDomain
	}
	if !pathRe.MatchString(remainder) {
		if strings.ToLower(remainder) != remainder {
			return imageRef{}, fmt.Errorf("invalid image name %q: repository names must be lowercase", remainder)
		}
		return imageRef{}, fmt.Errorf("invalid image name %q", remainder)
	}
	if domain == defaultDomain && !strings.Contains(remainder, "/") {
		remainder = officialNamespace + "/" + remainder
	}
	r.Domain, r.Path = domain, remainder
	// Like Docker, the limit applies to the fully qualified name.
	if len(r.Name()) > maxNameLength {
		return imageRef{}, fmt.Errorf("image name is longer than %d characters", maxNameLength)
	}
	return r, nil
}

// checkDigest validates a digest of a registered algorithm.
func checkDigest(d string) error {
	alg, hex, ok := strings.Cut(d, ":")
	if !ok {
		return fmt.Errorf("invalid digest %q", d)
	}
	n, known := digestLengths[alg]
	if !known {
		return fmt.Errorf("unsupported digest algorithm %q", alg)
	}
	if len(hex) != n || strings.Trim(hex, "0123456789abcdef") != "" {
		return fmt.Errorf("invalid %s digest %q", alg, d)
	}
	return nil
}

// Name returns the fully qualified image name, for example
// "docker.io/library/nginx".
func (r imageRef) Name() string { return r.Domain + "/" + r.Path }

// String returns the fully qualified reference with the tag and digest
// that were written; a missing tag stays missing.
func (r imageRef) String() string {
	s := r.Name()
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// Version returns the version recorded in the Package URL: the digest
// when there is one (it identifies the content), otherwise the tag, and
// "latest" for a reference that names neither, because that is the tag
// Docker pulls.
func (r imageRef) Version() string {
	switch {
	case r.Digest != "":
		return r.Digest
	case r.Tag != "":
		return r.Tag
	}
	return implicitTag
}

// Pinned reports whether the reference names a content digest.
func (r imageRef) Pinned() bool { return r.Digest != "" }

// Floating reports whether the reference names no digest and either no
// tag or the "latest" tag, so that it identifies no particular release.
func (r imageRef) Floating() bool {
	return r.Digest == "" && (r.Tag == "" || r.Tag == implicitTag)
}

// PURL returns the Package URL of the image following the purl-spec
// "docker" type: the default repository is Docker Hub, whose official
// images have no namespace (pkg:docker/nginx@1.27); images of other
// registries carry the registry in the repository_url qualifier
// (pkg:docker/owner/app@1.0?repository_url=ghcr.io).
func (r imageRef) PURL() packageurl.PackageURL {
	ns, name := "", r.Path
	if i := strings.LastIndexByte(r.Path, '/'); i >= 0 {
		ns, name = r.Path[:i], r.Path[i+1:]
	}
	var q packageurl.Qualifiers
	if r.Domain == defaultDomain {
		if ns == officialNamespace {
			ns = ""
		}
	} else {
		q = packageurl.QualifiersFromMap(map[string]string{"repository_url": r.Domain})
	}
	return *packageurl.NewPackageURL(packageurl.TypeDocker, ns, name, r.Version(), q, "")
}
