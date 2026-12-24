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
		{"https://https://u:pw@h.example/a", "", IssueAmbiguous},
		{"https://https//u:pw@h.example/a", "", IssueAmbiguous},
		{"https://https://token@h.example/a", "", IssueAmbiguous},
		{"https://https:/u%3Apw%40h.example/a", "", IssueAmbiguous},
		{"https://h.example/a.git@v1.0", "https://h.example/a.git@v1.0", ""},
		{"https://h.example//@scope/a", "https://h.example//@scope/a", ""},
		{"https://h.example/npm:x/@scope/a", "https://h.example/npm:x/@scope/a", ""},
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

func TestHideMisplacedCredentials(t *testing.T) {
	for raw, want := range map[string]string{
		"https://https://u:pw@h.example/a?x#y":  "https://https:/...@h.example/a?x#y",
		"https://https://token@h.example/a":     "https://https:/...@h.example/a",
		"https://https://u:p/w@h.example/@s/a":  "https://https:/...@h.example/@s/a",
		"https://https://u:p?w@h.example/a":     "https://https://...",
		"https://h/u%3Apw%40h.example":          "https://h/...@h.example",
		"https://h/u%253Apw%2540h.example":      "https://h/...@h.example",
		"git+ssh://git@h.example:org/r.git#a@b": "git+ssh://git@h.example:org/r.git#a@b",
		"https://h/@scope/a/-/a-1.0.0.tgz":      "https://h/@scope/a/-/a-1.0.0.tgz",
		"git+https://h/r.git@v1":                "git+https://h/r.git@v1",
		"https://u:p/w@h.example/a":             "https://...@h.example/a",
		"https://u:p#w@h.example/a":             "https://...",
		"https://h.example:8080/r.git@v1":       "https://h.example:8080/r.git@v1",
		"https://u:pw@h":                        "https://u:pw@h", // user information is the caller's
		"npm:a@1.0.0":                           "npm:a@1.0.0",
	} {
		if got := HideMisplacedCredentials(raw); got != want {
			t.Errorf("HideMisplacedCredentials(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestRedactText(t *testing.T) {
	for text, want := range map[string]string{
		`bad "a@https://u:s3cret@h.example/a": x`:         `bad "a@https://...@h.example/a": x`,
		`https://https://u:s3cret@h.example/a`:            `https://https:/...@h.example/a`,
		`https://s3cret@h.example and http://u:s3cret@h2`: `https://...@h.example and http://...@h2`,
		`"https://u:s3/cret@h.example/a"`:                 `"https://...@h.example/a"`,
		`"https://u:s3#cret@h.example/a"`:                 `"https://..."`,
		`"https://u:s3?cret@h.example/a"`:                 `"https://..."`,
		`"https://h.example/a?token=s3cret": bad`:         `"https://h.example/a?...": bad`,
		`git+ssh://git@h.example/o/r.git#main`:            `git+ssh://git@h.example/o/r.git#main`,
		`https://h.example:8080/r.git@v1`:                 `https://h.example:8080/r.git@v1`,
		`https://h.example:8080/@scope/a`:                 `https://h.example:8080/@scope/a`,
		`name a@1.0.0: no URL`:                            `name a@1.0.0: no URL`,
	} {
		if got := RedactText(text); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", text, got, want)
		}
	}
}

// FuzzRedactText checks that a password is gone wherever a URL with one is
// quoted, also when the URL was pasted twice.
func FuzzRedactText(f *testing.F) {
	f.Add("line 1: \"", "https://", "/a?b#c@d")
	f.Add("a@", "https://https://", "\" x")
	f.Add("", "git+ssh://git@h/", "")
	f.Fuzz(func(t *testing.T, before, scheme, after string) {
		if !strings.HasSuffix(scheme, "://") || strings.ContainsAny(scheme, " \t\r\n\v\f") {
			return
		}
		if got := RedactText(before + scheme + "u:S3CRETVALUE@h.example" + after); strings.Contains(got, "S3CRETVALUE") {
			t.Fatalf("password in %q", got)
		}
	})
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
