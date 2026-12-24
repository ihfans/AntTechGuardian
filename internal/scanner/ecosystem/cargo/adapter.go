// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

func init() {
	scanner.Register(Adapter{})
}

// File names handled by the adapter.
const (
	lockName     = "Cargo.lock"
	manifestName = "Cargo.toml"
)

// The index URLs of crates.io, as Cargo records them in lockfiles.
const (
	cratesIOGitIndex    = "https://github.com/rust-lang/crates.io-index"
	cratesIOSparseIndex = "https://index.crates.io/"
)

// Adapter parses Cargo manifests and lockfiles. The zero value is ready to
// use.
type Adapter struct{}

var _ domain.EcosystemAdapter = Adapter{}

// Name implements the scanner's Namer interface.
func (Adapter) Name() string { return "cargo" }

// Ecosystem implements [domain.EcosystemAdapter].
func (Adapter) Ecosystem() domain.Ecosystem { return domain.EcosystemCratesIO }

// Handles implements [domain.EcosystemAdapter].
func (Adapter) Handles(p string) bool {
	switch path.Base(p) {
	case lockName, manifestName:
		return true
	}
	return false
}

// Parse implements [domain.EcosystemAdapter].
func (Adapter) Parse(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if path.Base(p) == lockName {
		return parseLockfile(ctx, fsys, p)
	}
	return parseManifestFile(ctx, fsys, p)
}

// readFile reads a file from fsys and strips a UTF-8 byte order mark.
func readFile(fsys fs.FS, p string) ([]byte, error) {
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, err
	}
	return bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), nil
}

// readOptional reads a file that may be missing. A missing file yields nil
// data and no error; every other failure (a symbolic link, a file that is
// too large, an IO error) is an error, so a scan never silently loses
// information it needs.
func readOptional(fsys fs.FS, p string) ([]byte, error) {
	data, err := readFile(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	return data, nil
}

// exists reports whether p exists in fsys. Errors other than "does not
// exist" count as existing, so the caller fails closed.
func exists(fsys fs.FS, p string) bool {
	_, err := fs.Stat(fsys, p)
	return !errors.Is(err, fs.ErrNotExist)
}

// nameRe matches package names Cargo accepts: ASCII letters, digits, "-"
// and "_".
var nameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)

// validName reports whether s is a valid crate name.
func validName(s string) bool { return len(s) <= 128 && nameRe.MatchString(s) }

// purl returns the Package URL of a crate. Qualifiers may be nil.
func purl(name, version string, qualifiers map[string]string) string {
	var q packageurl.Qualifiers
	if len(qualifiers) > 0 {
		q = packageurl.QualifiersFromMap(qualifiers)
	}
	return packageurl.NewPackageURL(packageurl.TypeCargo, "", name, version, q, "").ToString()
}

// stripCredentials removes user information from a URL, so tokens
// embedded in registry or git URLs are never stored. With query set, the
// query string and fragment are removed too. Strings that are not URLs are
// returned unchanged.
func stripCredentials(s string, query bool) string {
	if !strings.Contains(s, "://") {
		return s
	}
	s = registryurl.HideMisplacedCredentials(s)
	u, err := url.Parse(s)
	if err != nil {
		// Not parseable: drop everything between the scheme and the last
		// "@" before the path, which is where credentials would be.
		i := strings.Index(s, "://") + 3
		rest := s[i:]
		end := strings.IndexAny(rest, "/?#")
		if end < 0 {
			end = len(rest)
		}
		if at := strings.LastIndexByte(rest[:end], '@'); at >= 0 {
			s = s[:i] + rest[at+1:]
		}
		if query {
			if j := strings.IndexAny(s, "?#"); j >= 0 {
				s = s[:j]
			}
		}
		return s
	}
	u.User = nil
	if query {
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		u.RawFragment = ""
	}
	return u.String()
}

// sourceKind is the kind of a Cargo.lock package source.
type sourceKind int

const (
	sourcePath sourceKind = iota // no source: a local path crate
	sourceRegistry
	sourceGit
)

// source is a parsed Cargo.lock "source" value.
type source struct {
	raw      string
	kind     sourceKind
	url      string // without the "registry+", "sparse+" or "git+" prefix
	commit   string // git only: the locked commit
	cratesIO bool
}

// parseSource parses the "source" of a Cargo.lock package. The empty
// string is a local path crate.
func parseSource(raw string) (source, error) {
	s := source{raw: raw}
	if raw == "" {
		return s, nil
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return s, fmt.Errorf("invalid source %q", raw)
	}
	kind, rest, ok := strings.Cut(raw, "+")
	if !ok {
		return s, fmt.Errorf("invalid source %q", raw)
	}
	switch kind {
	case "registry":
		s.kind = sourceRegistry
		s.cratesIO = rest == cratesIOGitIndex
	case "sparse":
		s.kind = sourceRegistry
		s.cratesIO = rest == cratesIOSparseIndex
	case "git":
		s.kind = sourceGit
	default:
		return s, fmt.Errorf("unsupported source kind %q in %q", kind, raw)
	}
	u, err := url.Parse(rest)
	if err != nil || u.Scheme == "" || (u.Host == "" && u.Scheme != "file") {
		return s, fmt.Errorf("invalid source URL %q", stripCredentials(raw, true))
	}
	s.url = rest
	if s.kind == sourceGit {
		s.commit = u.Fragment
		if s.commit == "" {
			return s, fmt.Errorf("git source %q has no locked commit", stripCredentials(raw, true))
		}
	} else if u.Fragment != "" {
		return s, fmt.Errorf("registry source %q has a fragment", stripCredentials(raw, true))
	}
	return s, nil
}

// qualifiers returns the Package URL qualifiers of a non-local source.
func (s source) qualifiers() map[string]string {
	switch {
	case s.kind == sourceGit:
		return map[string]string{"vcs_url": "git+" + stripCredentials(s.url, true) + "@" + s.commit}
	case s.kind == sourceRegistry && !s.cratesIO:
		return map[string]string{"repository_url": stripCredentials(s.url, true)}
	}
	return nil
}

// scopeRank orders scopes like the domain package: unknown counts as
// production.
func scopeRank(s domain.Scope) int {
	switch s {
	case domain.ScopeDev:
		return 1
	case domain.ScopePeer:
		return 2
	case domain.ScopeOptional:
		return 3
	default:
		return 4
	}
}

// bestScope returns the more important of two scopes. A known production
// scope beats unknown.
func bestScope(a, b domain.Scope) domain.Scope {
	ra, rb := scopeRank(a), scopeRank(b)
	switch {
	case ra > rb:
		return a
	case rb > ra:
		return b
	case a == domain.ScopeUnknown:
		return b
	}
	return a
}

// weakestScope returns the less important of two scopes, the scope of a
// path through both. A known scope beats unknown at the same rank.
func weakestScope(a, b domain.Scope) domain.Scope {
	ra, rb := scopeRank(a), scopeRank(b)
	switch {
	case ra < rb:
		return a
	case rb < ra:
		return b
	case a == domain.ScopeUnknown:
		return b
	}
	return a
}

// headerLines returns the 1-based line numbers of the lines that consist
// of header, such as "[[package]]". The numbers are informational; the
// caller drops them when the count does not match the decoded data.
func headerLines(data []byte, header string) []int {
	var out []int
	line := 1
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		var cur []byte
		if i < 0 {
			cur, data = data, nil
		} else {
			cur, data = data[:i], data[i+1:]
		}
		if string(bytes.TrimSpace(cur)) == header {
			out = append(out, line)
		}
		line++
	}
	return out
}

// within reports whether the slash-separated path p is dir or below it.
func within(p, dir string) bool {
	return dir == "." || p == dir || strings.HasPrefix(p, dir+"/")
}
