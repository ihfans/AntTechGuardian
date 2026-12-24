// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "strings"

// PackageNameKey returns the form of a package name under which two names
// of ecosystem e denote the same package. Advisories and scanned packages
// are compared by this key, while both keep their original spelling.
//
// For PyPI it is the normalized name of PEP 503: ASCII letters lowered and
// every run of "-", "_" and "." replaced by one "-", so "Django",
// "django" and "zope.interface"/"zope_interface" compare equal. Only ASCII
// is lowered, since valid PyPI names are ASCII; the database computes the
// same key with SQLite's lower(), which is ASCII-only too.
//
// For GitHub Actions it is the repository in lower case, "owner/repo",
// because GitHub does not distinguish letter case there. The package of an
// action is its whole repository, so a path after it is not part of the key;
// [ActionPath] returns it, and whoever matches an advisory that names a path
// has to compare it. A leading "https://github.com/" is ignored.
//
// Every other ecosystem compares names exactly: npm, Go module paths,
// crates.io, Pub and the rest publish one canonical spelling, which both
// lockfiles and advisories use.
func PackageNameKey(e Ecosystem, name string) string {
	switch e {
	case EcosystemPyPI:
		return pypiNameKey(name)
	case EcosystemGitHubActions:
		repo, _ := splitActionName(name)
		return asciiLower(repo)
	}
	return name
}

// ActionPath returns the path inside the repository that the name of a
// GitHub action has, for example "slim" for "super-linter/super-linter/slim",
// or "" for a name that means the whole repository.
func ActionPath(name string) string {
	_, path := splitActionName(name)
	return strings.Trim(path, "/")
}

const gitHubURL = "https://github.com/"

// splitActionName splits "owner/repo/path" after the repository.
func splitActionName(name string) (repo, path string) {
	if len(name) >= len(gitHubURL) && strings.EqualFold(name[:len(gitHubURL)], gitHubURL) {
		name = name[len(gitHubURL):]
	}
	i := strings.IndexByte(name, '/')
	if i < 0 {
		return name, ""
	}
	j := strings.IndexByte(name[i+1:], '/')
	if j < 0 {
		return name, ""
	}
	return name[:i+1+j], name[i+1+j+1:]
}

// asciiLower lowers ASCII letters only, like SQLite's lower().
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func pypiNameKey(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	sep := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '-' || c == '_' || c == '.':
			if !sep {
				b.WriteByte('-')
			}
			sep = true
			continue
		case 'A' <= c && c <= 'Z':
			c += 'a' - 'A'
		}
		sep = false
		b.WriteByte(c)
	}
	return b.String()
}
