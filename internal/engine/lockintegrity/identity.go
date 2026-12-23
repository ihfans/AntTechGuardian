// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"net/url"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
)

// identity is the outcome of comparing a URL with a package.
type identity int

const (
	identityUnknown identity = iota // the URL does not say
	identityMatch
	identityMismatch
)

// npmIdentity compares the tarball URL of an npm registry with the package
// name and version. The npm registry and its mirrors serve
// "<name>/-/<name without scope>-<version>.tgz"; some private registries
// repeat the scope in the file name. canonical is set for the public
// registries, where no other URL is a tarball of the package. expected is
// the path that was compared, for the report.
func npmIdentity(u, base registryurl.URL, name, version string, canonical bool) (id identity, expected string) {
	short := name
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		short = name[i+1:]
	}
	expected = name + "/-/" + short + "-" + version + ".tgz"
	p, err := url.PathUnescape(strings.TrimPrefix(u.Path, strings.TrimSuffix(base.Path, "/")))
	if err != nil {
		return identityMismatch, expected
	}
	p = strings.TrimPrefix(p, "/")
	dir, file, ok := strings.Cut(p, "/-/")
	if !ok {
		if canonical {
			return identityMismatch, expected
		}
		return identityUnknown, expected
	}
	if dir != name {
		// A private registry can have its repository in the path.
		prefix, found := strings.CutSuffix(dir, "/"+name)
		parent := prefix[strings.LastIndexByte(prefix, '/')+1:]
		if canonical || !found || strings.HasPrefix(parent, "@") {
			return identityMismatch, expected
		}
	}
	versions := []string{version}
	if v, _, ok := strings.Cut(version, "+"); ok {
		versions = append(versions, v) // registries drop build metadata
	}
	for _, v := range versions {
		if file == short+"-"+v+".tgz" || file == name+"-"+v+".tgz" {
			return identityMatch, expected
		}
	}
	return identityMismatch, expected
}

var sdistSuffixes = []string{".tar.gz", ".zip", ".tar.bz2", ".tgz", ".tar.xz", ".tar.Z", ".tar"}

// pythonIdentity compares a release file name with the project name and
// version. Wheel names are defined by the packaging specifications; source
// archives are "<name>-<version>" with some freedom in older releases, so
// for them, and for eggs and installers, only a different project name or a
// version that parses and differs is a mismatch.
func pythonIdentity(file, name, version string) identity {
	if dec, err := url.PathUnescape(file); err == nil {
		file = dec
	}
	file = file[strings.LastIndexAny(file, `/\`)+1:]
	if stem, ok := strings.CutSuffix(file, ".whl"); ok {
		parts := strings.Split(stem, "-")
		if len(parts) != 5 && len(parts) != 6 {
			return identityMismatch
		}
		if pyName(parts[0]) != pyName(name) || !sameVersion(strings.ReplaceAll(parts[1], "_", "+"), version) &&
			!sameVersion(strings.ReplaceAll(parts[1], "_", "-"), version) {
			return identityMismatch
		}
		return identityMatch
	}
	for _, suf := range sdistSuffixes {
		stem, ok := strings.CutSuffix(file, suf)
		if !ok {
			continue
		}
		return sdistIdentity(stem, name, version)
	}
	return identityUnknown
}

// sdistIdentity compares "<name>-<version>". The name can contain "-", so
// every split is tried.
func sdistIdentity(stem, name, version string) identity {
	name = pyName(name)
	for i := range len(stem) {
		if stem[i] != '-' || pyName(stem[:i]) != name {
			continue
		}
		rest := stem[i+1:]
		if sameVersion(rest, version) {
			return identityMatch
		}
		if isVersion(rest) {
			return identityMismatch
		}
		// "foo-bar-1.0" is a release of foo-bar, not of foo.
		if j := strings.LastIndexByte(rest, '-'); j > 0 && (rest[0] < '0' || rest[0] > '9') && isVersion(rest[j+1:]) {
			return identityMismatch
		}
		return identityUnknown
	}
	if strings.HasPrefix(pyName(stem), name) {
		return identityUnknown // "foo1.0"
	}
	return identityMismatch
}

func isVersion(s string) bool {
	_, err := pep440.Parse(s)
	return err == nil
}

func sameVersion(a, b string) bool {
	c, err := pep440.Compare(a, b)
	if err != nil {
		return a == b
	}
	return c == 0
}

// pyName normalizes a project name like PEP 503.
func pyName(s string) string {
	var b strings.Builder
	sep := false
	for _, r := range strings.ToLower(s) {
		if r == '-' || r == '_' || r == '.' {
			sep = true
			continue
		}
		if sep {
			b.WriteByte('-')
			sep = false
		}
		b.WriteRune(r)
	}
	if sep {
		b.WriteByte('-')
	}
	return b.String()
}
