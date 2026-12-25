// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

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
	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
)

func init() {
	scanner.Register(Adapter{})
}

// File names handled by the adapter.
const (
	poetryLock  = "poetry.lock"
	uvLock      = "uv.lock"
	pipfile     = "Pipfile"
	pipfileLock = "Pipfile.lock"
	pdmLock     = "pdm.lock"
	pyproject   = "pyproject.toml"
	pylock      = "pylock.toml"
	setupPy     = "setup.py"
	setupCfg    = "setup.cfg"
)

// pylockPattern matches the lockfiles of the standard format that have a
// name, such as pylock.dev.toml.
const pylockPattern = "pylock.*.toml"

// requirementsPattern matches pip requirements files by base name.
const requirementsPattern = "requirements*.txt"

// Adapter parses the manifests and lockfiles of the Python ecosystem. The
// zero value is ready to use.
type Adapter struct{}

var _ domain.EcosystemAdapter = Adapter{}

// Name implements the scanner's Namer interface.
func (Adapter) Name() string { return "pypi" }

// Ecosystem implements [domain.EcosystemAdapter].
func (Adapter) Ecosystem() domain.Ecosystem { return domain.EcosystemPyPI }

// Handles implements [domain.EcosystemAdapter].
func (Adapter) Handles(p string) bool {
	switch base := path.Base(p); base {
	case poetryLock, uvLock, pipfile, pipfileLock, pdmLock, pyproject, setupPy, setupCfg:
		return true
	default:
		ok, err := path.Match(requirementsPattern, base)
		return err == nil && ok || isPylock(base)
	}
}

// isPylock reports whether base is the name of a standard lockfile.
func isPylock(base string) bool {
	ok, err := path.Match(pylockPattern, base)
	return base == pylock || err == nil && ok
}

// Parse implements [domain.EcosystemAdapter].
func (Adapter) Parse(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base := path.Base(p)
	if isPylock(base) {
		return parsePylock(ctx, fsys, p)
	}
	switch base {
	case setupPy:
		return parseSetupPy(ctx, fsys, p)
	case setupCfg:
		return parseSetupCfg(ctx, fsys, p)
	case poetryLock:
		return parsePoetry(ctx, fsys, p)
	case uvLock:
		return parseUV(ctx, fsys, p)
	case pipfileLock:
		return parsePipfileLock(ctx, fsys, p)
	case pipfile:
		return parsePipfile(ctx, fsys, p)
	case pdmLock:
		return parsePDM(ctx, fsys, p)
	case pyproject:
		return parsePyproject(ctx, fsys, p)
	}
	return parseRequirements(ctx, fsys, p)
}

// readFile reads a file from fsys and strips a UTF-8 byte order mark.
func readFile(fsys fs.FS, p string) ([]byte, error) {
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, err
	}
	return bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), nil
}

// sibling returns the path of name in the directory of p.
func sibling(p, name string) string {
	return path.Join(path.Dir(p), name)
}

// readOptional reads a sibling file. A missing file yields nil data and no
// error; every other failure (a symbolic link, a file that is too large,
// an IO error) is an error, so a scan never silently loses the direct
// dependency information it needs.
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

var (
	nameRe   = regexp.MustCompile(`^(?i:[a-z0-9]|[a-z0-9][a-z0-9._-]*[a-z0-9])$`)
	normRunR = regexp.MustCompile(`[-_.]+`)
)

// validName reports whether s is a valid Python distribution name.
func validName(s string) bool { return len(s) <= 512 && nameRe.MatchString(s) }

// normalizeName returns the normalized form of a distribution name: lower
// case, with every run of "-", "_" and "." replaced by "-".
func normalizeName(s string) string {
	return strings.ToLower(normRunR.ReplaceAllString(s, "-"))
}

// normalizeVersion returns the canonical PEP 440 form of v, or v itself
// when it is not a valid PEP 440 version (legacy versions still identify
// one exact release).
func normalizeVersion(v string) string {
	if n, err := pep440.Normalize(v); err == nil {
		return n
	}
	return strings.TrimSpace(v)
}

// purl returns the Package URL of a PyPI package. Qualifiers may be nil.
func purl(name, version string, qualifiers map[string]string) string {
	var q packageurl.Qualifiers
	if len(qualifiers) > 0 {
		q = packageurl.QualifiersFromMap(qualifiers)
	}
	return packageurl.NewPackageURL(packageurl.TypePyPi, "", normalizeName(name), version, q, "").ToString()
}

// stripCredentials removes user information and the query string from a
// URL, so tokens embedded in index or VCS URLs are never stored. Strings
// that are not URLs are returned unchanged.
func stripCredentials(s string) string {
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
			if strings.Contains(rest[:at], `\`) {
				// Some parsers read a backslash as "/", so the host is the
				// text before it. Keep the URL recognizably ambiguous.
				return s[:i] + `\` + rest[at+1:]
			}
			s = s[:i] + rest[at+1:]
		}
		if q := strings.IndexByte(s, '?'); q >= 0 {
			_, fragment, ok := strings.Cut(s[q:], "#")
			s = s[:q]
			if ok {
				s += "#" + fragment
			}
		}
		return s
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	return u.String()
}

// sourceKind classifies a direct reference URL.
func sourceKind(u string) domain.RequirementKind {
	lower := strings.ToLower(u)
	switch {
	case strings.HasPrefix(lower, "git+"), strings.HasPrefix(lower, "hg+"),
		strings.HasPrefix(lower, "svn+"), strings.HasPrefix(lower, "bzr+"),
		strings.HasPrefix(lower, "git://"), strings.HasPrefix(lower, "ssh://"):
		return domain.RequirementVCS
	case strings.HasPrefix(lower, "file:"):
		return domain.RequirementPath
	case strings.Contains(lower, "://"):
		return domain.RequirementURL
	}
	return domain.RequirementPath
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
// path through both.
func weakestScope(a, b domain.Scope) domain.Scope {
	if scopeRank(a) <= scopeRank(b) {
		return a
	}
	return b
}

// lineIndex maps the n-th occurrence of a TOML array-of-tables header such
// as "[[package]]" to its 1-based line number. It is only used for
// informational locations; if the count does not match the decoded data the
// caller drops the line numbers.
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

// lineAt returns lines[i] when the header count matches n, else 0.
func lineAt(lines []int, n, i int) int {
	if len(lines) != n || i < 0 || i >= n {
		return 0
	}
	return lines[i]
}
