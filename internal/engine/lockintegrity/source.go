// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// sourceKind classifies where a lockfile entry says a package comes from.
type sourceKind int

const (
	// sourceNone: the entry records no source.
	sourceNone sourceKind = iota
	// sourceImplied: the entry says that the package comes from the
	// configured registry, without naming it (Yarn 2 "npm:" locators).
	sourceImplied
	// sourceURL: a file downloaded from a URL.
	sourceURL
	// sourceGit: a version control checkout.
	sourceGit
	// sourceLocal: a file or directory on the machine.
	sourceLocal
	// sourceUnknown: anything else. It is reported, never accepted.
	sourceUnknown
)

// How a version control source is pinned.
const (
	pinFull        = "full"        // a complete commit hash
	pinAbbreviated = "abbreviated" // a shortened commit hash
	pinNone        = "none"        // a branch, a tag or nothing
)

// Issues of sources, besides those of package registryurl.
const (
	issueUnknownScheme = "unknown_scheme"
	issueInsecure      = "unencrypted_transport"
)

// source is a classified source.
type source struct {
	kind sourceKind
	// url is the parsed URL; only valid when issue is empty.
	url registryurl.URL
	// issue says why the source could not be parsed with certainty.
	issue string
	// commit and pin describe a version control source.
	commit, pin string
	// shown is the source without credentials, query and fragment.
	shown string
}

// maxLocatorDepth bounds nested Yarn "patch:" locators.
const maxLocatorDepth = 4

var (
	// scpRe is the scp-like form of an SSH URL: user@host:path.
	scpRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+@([^/:@\s\\]+):([^:\s\\][^\s\\]*)$`)
	// repoRe is the "owner/repository" after a forge shorthand.
	repoRe = regexp.MustCompile(`^/?[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*(#.*)?$`)
	hexRe  = regexp.MustCompile(`^[0-9a-f]+$`)
	// schemeRe is the scheme of an absolute URL or a "name:" protocol.
	schemeRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):`)
)

// forges maps the shorthand protocols of npm and Bun to their hosts.
var forges = map[string]string{
	"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org", "gist": "gist.github.com",
}

// classify reads a recorded source. vcs says that the format marks it as a
// version control checkout; name is the package name, which starts the
// locators of Yarn 2 ("name@npm:1.0.0").
func classify(raw, name string, vcs bool) source {
	return classifyDepth(raw, name, vcs, 0)
}

func classifyDepth(raw, name string, vcs bool, depth int) source {
	if raw == "" {
		return source{kind: sourceNone}
	}
	if depth > maxLocatorDepth {
		return unknown(raw, string(registryurl.IssueMalformed))
	}
	if ref, ok := strings.CutPrefix(raw, name+"@"); ok && name != "" {
		return classifyLocator(ref, depth)
	}
	if m := scpRe.FindStringSubmatch(raw); m != nil && !strings.Contains(raw, "://") {
		return git("ssh://" + m[1] + "/" + strings.TrimPrefix(m[2], "/"))
	}
	m := schemeRe.FindStringSubmatch(raw)
	if m == nil {
		if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `\\`) {
			return unknown(raw, string(registryurl.IssueMalformed)) // names a host
		}
		if vcs {
			return source{kind: sourceGit, issue: string(registryurl.IssueMalformed), pin: pinNone, shown: show(raw)}
		}
		return source{kind: sourceLocal, shown: show(raw)}
	}
	scheme := strings.ToLower(m[1])
	rest := raw[len(m[0]):]
	if host, ok := forges[scheme]; ok && !strings.HasPrefix(rest, "//") {
		if !repoRe.MatchString(rest) {
			return unknown(raw, string(registryurl.IssueMalformed))
		}
		return git("ssh://" + host + "/" + strings.TrimPrefix(rest, "/"))
	}
	if tool, inner, ok := strings.Cut(scheme, "+"); ok {
		switch tool {
		case "git", "hg", "svn", "bzr":
			if inner == "file" {
				return source{kind: sourceLocal, shown: show(raw)}
			}
			return git(raw[len(tool)+1:])
		}
		return unknown(raw, issueUnknownScheme)
	}
	switch scheme {
	case "file":
		if h, ok := strings.CutPrefix(rest, "//"); ok && h != "" && h[0] != '/' {
			return unknown(raw, issueUnknownScheme) // a file on another host
		}
		return source{kind: sourceLocal, shown: show(raw)}
	case "link", "portal", "workspace":
		return source{kind: sourceLocal, shown: show(raw)}
	case "git", "ssh":
		return git(raw)
	case "http", "https":
	default:
		return unknown(raw, issueUnknownScheme)
	}
	if vcs {
		return git(raw)
	}
	u, err := registryurl.Parse(raw)
	if err != nil {
		return unknown(raw, issueOf(err))
	}
	if g, ok := forgeArchive(u); ok {
		return g
	}
	if strings.HasSuffix(u.Path, ".git") || strings.HasPrefix(u.Fragment, "commit=") {
		return git(raw)
	}
	return source{kind: sourceURL, url: u, shown: u.String()}
}

// classifyLocator reads the reference of a Yarn 2 locator.
func classifyLocator(ref string, depth int) source {
	if rest, ok := strings.CutPrefix(ref, "npm:"); ok {
		_, params, _ := strings.Cut(rest, "::")
		if params == "" {
			return source{kind: sourceImplied}
		}
		q, err := url.ParseQuery(params)
		archive := q["__archiveUrl"]
		switch {
		case err != nil || len(archive) > 1:
			return unknown(ref, string(registryurl.IssueAmbiguous))
		case len(archive) == 0:
			return source{kind: sourceImplied}
		}
		return classifyDepth(archive[0], "", false, depth+1)
	}
	if rest, ok := strings.CutPrefix(ref, "patch:"); ok {
		// The patched package, URL-encoded, up to "#".
		inner, _, _ := strings.Cut(rest, "#")
		dec, err := url.PathUnescape(inner)
		if err != nil || len(dec) < 2 {
			return unknown(ref, string(registryurl.IssueMalformed))
		}
		at := strings.IndexByte(dec[1:], '@') + 1
		if at < 1 {
			return unknown(ref, string(registryurl.IssueMalformed))
		}
		return classifyDepth(dec, dec[:at], false, depth+1)
	}
	return classifyDepth(ref, "", false, depth+1)
}

func issueOf(err error) string {
	var e *registryurl.Error
	if errors.As(err, &e) {
		return string(e.Issue)
	}
	return string(registryurl.IssueMalformed)
}

func unknown(raw, issue string) source {
	return source{kind: sourceUnknown, issue: issue, shown: show(raw)}
}

// git reads the URL of a version control checkout. The commit is in the
// fragment ("#<commit>", "#commit=<commit>") or, for pip, after an "@" in
// the path.
func git(raw string) source {
	s := source{kind: sourceGit}
	u, err := registryurl.Parse(raw)
	if err != nil {
		s.issue, s.pin, s.shown = issueOf(err), pinNone, show(raw)
		return s
	}
	for part := range strings.SplitSeq(u.Fragment, "&") {
		if v, ok := strings.CutPrefix(part, "commit="); ok {
			s.commit = v
		} else if s.commit == "" && !strings.ContainsAny(part, "=:") {
			s.commit = part
		}
	}
	if i := strings.LastIndexByte(u.Path, '@'); i > 0 && u.Path[i-1] != '/' {
		if s.commit == "" {
			s.commit = u.Path[i+1:]
		}
		u.Path = u.Path[:i]
	}
	s.pin = pinOf(s.commit)
	s.url, s.shown = u, u.String()
	return s
}

func pinOf(commit string) string {
	switch {
	case !hexRe.MatchString(commit):
		return pinNone
	case len(commit) == 40 || len(commit) == 64:
		return pinFull
	case len(commit) >= 7:
		return pinAbbreviated
	}
	return pinNone
}

// forgeArchive recognizes the archive URLs package managers write for a
// dependency on a hosted repository: the archive of one commit.
func forgeArchive(u registryurl.URL) (source, bool) {
	if u.Port != "" {
		return source{}, false
	}
	seg := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	var repo, commit string
	switch {
	case u.Host == "codeload.github.com" && len(seg) == 4 && seg[2] == "tar.gz":
		repo, commit = "github.com/"+seg[0]+"/"+seg[1], seg[3]
	case u.Host == "bitbucket.org" && len(seg) == 4 && seg[2] == "get" && strings.HasSuffix(seg[3], ".tar.gz"):
		repo, commit = "bitbucket.org/"+seg[0]+"/"+seg[1], strings.TrimSuffix(seg[3], ".tar.gz")
	default:
		return source{}, false
	}
	r, err := registryurl.Parse(u.Scheme + "://" + repo)
	if err != nil {
		return source{}, false
	}
	return source{kind: sourceGit, url: r, commit: commit, pin: pinOf(commit), shown: r.String()}, true
}

// insecure reports whether the transport neither encrypts nor
// authenticates the server.
func (s source) insecure() bool {
	return s.issue == "" && (s.kind == sourceURL || s.kind == sourceGit) && insecureScheme(s.url.Scheme)
}

func insecureScheme(scheme string) bool { return scheme != "https" && scheme != "ssh" }

// maxShown bounds how much of an unparseable source is shown.
const maxShown = 200

// show returns a source that could not be parsed without the parts that can
// hold credentials.
func show(raw string) string {
	raw = registryurl.HideMisplacedCredentials(raw)
	scheme := ""
	if m := schemeRe.FindString(raw); m != "" && strings.HasPrefix(raw[len(m):], "//") {
		scheme = raw[:len(m)+2]
	}
	cut, at := strings.IndexAny(raw, "?#"), strings.LastIndexByte(raw, '@')
	switch {
	case cut >= 0 && at > cut:
		// Either a password with "?" or "#", or a query with "@": both
		// sides of "@" can be secret.
		return clip(scheme) + "..."
	case cut >= 0:
		raw = raw[:cut]
	}
	if at >= 0 && !scopeAt(raw[len(scheme):]) {
		// The text before "@" may be a password; keep the scheme.
		raw = scheme + "..." + raw[at:]
	}
	return clip(raw)
}

// scopeAt reports whether the only "@" of a URL without its scheme starts an
// npm scope ("host/@scope/name") and nothing before it can be a password.
func scopeAt(rest string) bool {
	host, _, ok := strings.Cut(rest, "/@")
	return ok && strings.Count(rest, "@") == 1 && !strings.ContainsAny(host, `:\/`)
}

// clip bounds the length of s and replaces invalid UTF-8.
func clip(s string) string {
	raw := strings.ToValidUTF8(s, "\uFFFD")
	if len(raw) > maxShown {
		cut := maxShown
		for !utf8.RuneStart(raw[cut]) {
			cut--
		}
		raw = raw[:cut] + "..."
	}
	return raw
}
