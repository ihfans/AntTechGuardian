// SPDX-License-Identifier: AGPL-3.0-or-later

package registryurl

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func issue(err error) Issue {
	var e *Error
	if errors.As(err, &e) {
		return e.Issue
	}
	return ""
}

func TestParse(t *testing.T) {
	tests := []struct {
		raw, want string
		issue     Issue
	}{
		{"https://registry.npmjs.org/a/-/a-1.0.0.tgz", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", ""},
		{"HTTPS://Registry.NPMjs.org:443/a", "https://registry.npmjs.org/a", ""},
		{"https://registry.npmjs.org:8443/a", "https://registry.npmjs.org:8443/a", ""},
		{"http://registry.npmjs.org:443/a", "http://registry.npmjs.org:443/a", ""},
		{"https://registry.npmjs.org@evil.example/a?token=s#f", "https://evil.example/a", ""},
		{"https://user:pw@registry.npmjs.org/a", "https://registry.npmjs.org/a", ""},
		{"https://[::1]:8080/a", "https://[::1]:8080/a", ""},
		{"https://registry.npmjs.org", "https://registry.npmjs.org", ""},
		{`https://registry.npmjs.org\@evil.example/a`, "", IssueAmbiguous},
		{"https://registry.npmjs.org@x@evil.example/a", "", IssueAmbiguous},
		{"https://registry.npmjs.org/a/../b", "", IssueAmbiguous},
		{"https://registry.npmjs.org/a/%2e%2E/b", "", IssueAmbiguous},
		{"https://registry.npmjs.org/a/%252e%252e/b", "", IssueAmbiguous},
		{"https://registry.npmjs.org/a%5cb", "", IssueAmbiguous},
		{"https://registry.npmjs.org/a b", "", IssueAmbiguous},
		{"https://registry%2enpmjs.org/a", "", IssueAmbiguous},
		{"https://registry.npmjs.org./a", "", IssueHost},
		{"https://registry..org/a", "", IssueHost},
		{"https://r\u0435gistry.npmjs.org/a", "", IssueIDN}, // Cyrillic
		{"https://xn--rgistry-3of.npmjs.org/a", "", IssueIDN},
		{"registry.npmjs.org/a", "", IssueMalformed},
		{"https:///a", "", IssueMalformed},
		{"https://h:port/a", "", IssueMalformed},
		{"https://h/%zz", "", IssueMalformed},
		{"", "", IssueMalformed},
		{"https://h/" + strings.Repeat("a", maxLength), "", IssueMalformed},
	}
	for _, tt := range tests {
		u, err := Parse(tt.raw)
		if issue(err) != tt.issue || (err == nil && u.String() != tt.want) {
			t.Errorf("Parse(%q) = %q, %v; want %q, issue %q", tt.raw, u, err, tt.want, tt.issue)
		}
	}
}

func TestWithin(t *testing.T) {
	tests := []struct {
		u, base string
		want    bool
	}{
		{"https://h.example/npm/a", "https://h.example/npm/", true},
		{"https://h.example/npm", "https://h.example/npm/", true},
		{"https://h.example/npm-evil/a", "https://h.example/npm/", false},
		{"https://h.example/other/a", "https://h.example/npm", false},
		{"https://h.example/a", "https://h.example/", true},
		{"https://h.example.evil.example/a", "https://h.example/", false},
		{"https://h.example:444/a", "https://h.example/", false},
		{"http://h.example/a", "https://h.example/", true},
		{"http://h.example:443/a", "https://h.example/", false},
	}
	for _, tt := range tests {
		u, err := Parse(tt.u)
		if err != nil {
			t.Fatal(err)
		}
		base, err := ParseRegistry(tt.base)
		if err != nil {
			t.Fatal(err)
		}
		if got := u.Within(base); got != tt.want {
			t.Errorf("%s within %s = %v", tt.u, tt.base, got)
		}
	}
}

func TestParseRegistryRejects(t *testing.T) {
	for _, raw := range []string{
		"http://h.example/", "https://user:s3cret@h.example/", "https://h.example/?x=s3cret", "https://h.example/#", "h.example",
		"https://h.example/*", "https://h.example/a//b", "https://h.example/%61", "https://h.example/../a", "https://*.example/", "file:///tmp",
	} {
		_, err := ParseRegistry(raw)
		if err == nil {
			t.Errorf("%q accepted", raw)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: error shows the credentials: %v", raw, err)
		}
	}
}

// FuzzParse checks that an accepted URL reads the same after it is written
// out again, and that the result never carries credentials.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"https://registry.npmjs.org/a/-/a-1.0.0.tgz#0123", "https://a:b@h.example:8443/x%2fy?q", "http://[::1]/", `https://h\@e/`, "ssh://git@h/a.git",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > maxLength/3 {
			return // escaping may make an accepted URL longer than the limit
		}
		u, err := Parse(raw)
		if err != nil {
			if issue(err) == "" {
				t.Fatalf("error without issue: %v", err)
			}
			return
		}
		s := u.String()
		again, err := Parse(s)
		if err != nil || again.String() != s || again.Userinfo || again.Query != "" || again.Fragment != "" {
			t.Fatalf("%q -> %q -> %+v, %v", raw, s, again, err)
		}
		std, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(std.Hostname(), u.Host) {
			t.Fatalf("%q: host %q differs from net/url", raw, u.Host)
		}
	})
}
