// SPDX-License-Identifier: AGPL-3.0-or-later

// Package registryurl parses and compares the URLs of package registries
// and package artifacts strictly.
//
// URL parsers disagree about unusual input: a backslash, a second "@", an
// encoded dot segment or a host outside ASCII can name one server for the
// tool that checks a URL and another one for the package manager that
// downloads from it. [Parse] therefore accepts only URLs every parser reads
// the same way and reports an [Issue] for the rest. Callers must treat an
// issue as "not a known registry", never as a match.
package registryurl

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

// maxLength bounds the URLs accepted from untrusted files.
const maxLength = 4096

// Issue says why a URL cannot be compared with certainty. Issues are stable
// identifiers that appear in reports.
type Issue string

// Issues.
const (
	// IssueMalformed: the text is not an absolute URL with a host, or is
	// longer than 4096 bytes.
	IssueMalformed Issue = "malformed_url"
	// IssueAmbiguous: URL parsers disagree about the text (backslashes,
	// white space, control characters, several "@", encoded or relative
	// path segments).
	IssueAmbiguous Issue = "ambiguous_url"
	// IssueIDN: the host has characters outside ASCII or an "xn--" label,
	// so it can look like another host.
	IssueIDN Issue = "internationalized_host"
	// IssueHost: the host has a trailing dot, an empty label or a
	// character that is not allowed in host names.
	IssueHost Issue = "unusual_host"
)

// Error is a URL that [Parse] rejects. It never contains the URL, which may
// hold credentials.
type Error struct{ Issue Issue }

func (e *Error) Error() string { return "URL rejected: " + string(e.Issue) }

// URL is a strictly parsed URL. User information, query and fragment are
// not part of it, so it can be shown in a report.
type URL struct {
	// Scheme is lower case.
	Scheme string
	// Host is lower case, without port.
	Host string
	// Port is empty when it is the default port of the scheme.
	Port string
	// Path is the path as written (still percent-encoded); it is empty or
	// starts with "/".
	Path string
	// Query and Fragment are the raw values. They are not included in
	// [URL.String].
	Query, Fragment string
	// Userinfo reports that the URL had user information.
	Userinfo bool
}

var defaultPorts = map[string]string{"https": "443", "http": "80", "ssh": "22", "git": "9418"}

// Parse parses an absolute URL with a host.
func Parse(raw string) (URL, error) {
	if raw == "" || len(raw) > maxLength || !strings.Contains(raw, "://") {
		return URL{}, &Error{IssueMalformed}
	}
	for i := range len(raw) {
		if c := raw[i]; c <= ' ' || c == 0x7f || c == '\\' {
			return URL{}, &Error{IssueAmbiguous}
		}
	}
	scheme, rest, _ := strings.Cut(raw, "://")
	authority := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority = rest[:i]
	}
	if strings.Count(authority, "@") > 1 {
		return URL{}, &Error{IssueAmbiguous}
	}
	hostport := authority[strings.IndexByte(authority, '@')+1:]
	if strings.ContainsFunc(hostport, func(r rune) bool { return r > 0x7e }) {
		return URL{}, &Error{IssueIDN}
	}
	if strings.Contains(hostport, "%") {
		return URL{}, &Error{IssueAmbiguous}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || !strings.EqualFold(u.Scheme, scheme) {
		return URL{}, &Error{IssueMalformed}
	}
	out := URL{
		Scheme: strings.ToLower(u.Scheme), Host: strings.ToLower(u.Hostname()), Port: u.Port(),
		Path: u.EscapedPath(), Query: u.RawQuery, Fragment: u.EscapedFragment(), Userinfo: u.User != nil,
	}
	if out.Port == defaultPorts[out.Scheme] {
		out.Port = ""
	}
	if err := checkHost(out.Host, strings.HasPrefix(u.Host, "[")); err != nil {
		return URL{}, err
	}
	if ambiguousPath(out.Path) {
		return URL{}, &Error{IssueAmbiguous}
	}
	return out, nil
}

func checkHost(h string, ipv6 bool) error {
	if h == "" {
		return &Error{IssueMalformed}
	}
	if ipv6 {
		if strings.Trim(h, "0123456789abcdef:.") != "" {
			return &Error{IssueHost}
		}
		return nil
	}
	for label := range strings.SplitSeq(h, ".") {
		if strings.HasPrefix(label, "xn--") {
			return &Error{IssueIDN}
		}
		if label == "" || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return &Error{IssueHost}
		}
	}
	return nil
}

// ambiguousPath reports whether a path has dot segments, also encoded ones,
// which a client removes before it sends the request, an encoded backslash
// or control character, or another URL, which can hold credentials.
func ambiguousPath(p string) bool {
	dec, err := url.PathUnescape(p)
	if err != nil {
		return true
	}
	// A second level of encoding ("%252e") is decoded by some servers.
	if again, err := url.PathUnescape(dec); err == nil && again != dec {
		dec = again
	}
	if strings.ContainsFunc(dec, func(r rune) bool { return r < ' ' || r == 0x7f || r == '\\' }) || strings.Contains(dec, "://") {
		return true
	}
	for seg := range strings.SplitSeq(dec, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// HostPort returns the host with its port, if that is not the default.
func (u URL) HostPort() string {
	h := u.Host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if u.Port != "" {
		h += ":" + u.Port
	}
	return h
}

// Origin returns scheme, host and port, for example "https://example.com".
func (u URL) Origin() string { return u.Scheme + "://" + u.HostPort() }

// String returns the URL without user information, query and fragment.
func (u URL) String() string { return u.Origin() + u.Path }

// Within reports whether u lies below the registry base: the same host and
// port, and a path that equals the path of base or continues it at a "/".
// The scheme is not compared, except that a port is relative to it: callers
// report an unencrypted scheme on its own.
func (u URL) Within(base URL) bool {
	if u.Host != base.Host || u.Port != base.Port {
		return false
	}
	prefix := strings.TrimSuffix(base.Path, "/")
	return prefix == "" || u.Path == prefix || strings.HasPrefix(u.Path, prefix+"/")
}

// ParseRegistry parses a registry URL of the configuration: an https URL
// without credentials, query and fragment. The error never repeats the
// value, because it may hold a password.
func ParseRegistry(raw string) (URL, error) {
	u, err := Parse(raw)
	switch {
	case err != nil:
		var e *Error
		if errors.As(err, &e) && e.Issue == IssueMalformed {
			return URL{}, errors.New("is not an absolute URL such as https://registry.example.com/npm/")
		}
		return URL{}, fmt.Errorf("is not accepted (%w); use a plain ASCII host and a path without \"..\"", err)
	case u.Userinfo:
		return URL{}, errors.New("must not contain credentials")
	case u.Scheme != "https":
		return URL{}, errors.New("must use https")
	case u.Query != "" || u.Fragment != "" || strings.ContainsAny(raw, "?#"):
		return URL{}, errors.New("must not have a query or fragment")
	case strings.Contains(u.Path, "//") || strings.Contains(u.Path, "%") || strings.ContainsAny(u.Path, "*"):
		return URL{}, errors.New("must have a plain path: patterns, encoded characters and empty segments are not supported")
	}
	if u.Path != "" {
		u.Path = path.Clean(u.Path)
	}
	return u, nil
}
