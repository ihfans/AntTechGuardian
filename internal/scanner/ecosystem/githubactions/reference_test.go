// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"strings"
	"testing"
)

const sha = "11bd71901bbe5b1630ceea73d27597364c9af683"

func TestParseReference(t *testing.T) {
	for in, want := range map[string]reference{
		"actions/checkout@v4":                 {Owner: "actions", Repo: "checkout", Ref: "v4"},
		"github/codeql-action/init@" + sha:    {Owner: "github", Repo: "codeql-action", Path: "init", Ref: sha},
		"o/r/a/b@refs/heads/x/y":              {Owner: "o", Repo: "r", Path: "a/b", Ref: "refs/heads/x/y"},
		`o\r\a@v1`:                            {Owner: "o", Repo: "r", Path: "a", Ref: "v1"},
		"o//r/@v1":                            {Owner: "o", Repo: "r", Ref: "v1"},
		"emu_user/.github@main":               {Owner: "emu_user", Repo: ".github", Ref: "main"},
		"o/r/.github/workflows/x.yml@v1+meta": {Owner: "o", Repo: "r", Path: ".github/workflows/x.yml", Ref: "v1+meta"},
		"docker://alpine:3":                   {Kind: referenceImage, Image: "alpine:3"},
		"./":                                  {Kind: referenceLocal},
		"./a/../b":                            {Kind: referenceLocal, Local: "a/../b"},
		`.\a\b`:                               {Kind: referenceLocal, Local: "a/b"},
		"./a@b":                               {Kind: referenceLocal, Local: "a@b"},
		"$/a/b":                               {Kind: referenceLocal, Local: "a/b"},
	} {
		got, err := parseReference(in)
		if err != nil || got != want {
			t.Errorf("parseReference(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "checkout", "checkout@v4", "actions/checkout", "actions/checkout@", "@v1", "a/b@v1@v2",
		"actions/checkout@${{ env.REF }}", "${{ matrix.action }}", "$/a@v1", "../a", "/a@v1",
		"a/b@v 1", "a/b@v1 ", " a/b@v1", "a/b@v1..v2", "a/b@-/", "a/b@/x", "a/b@x//y", "a/b@x.lock", "a/b@.x", "a/b@v1:x",
		"a/../b@v1", "a/b/../c@v1", "a/b/./c@v1", "a/..@v1", "a b/c@v1", "a/b?c@v1", "-a/b@v1", "a/b@v1\x1b", "a/b\n@v1",
		"https://github.com/a/b@v1", "DOCKER://alpine", "a/b@" + strings.Repeat("x", maxReferenceLength),
	} {
		if got, err := parseReference(in); err == nil {
			t.Errorf("parseReference(%q) = %+v, want an error", in, got)
		}
	}
}

// TestPURLIgnoresLetterCase: GitHub finds the same repository, so the
// identity is the same, while the ref keeps its case.
func TestPURLIgnoresLetterCase(t *testing.T) {
	for in, want := range map[string]string{
		"Azure/Login@V1":          "pkg:github/azure/login@V1",
		"azure/login/sub@V1":      "pkg:github/azure/login@V1",
		"a/b@refs/heads/x#y":      "pkg:github/a/b@refs%2Fheads%2Fx%23y",
		"a/b@" + sha:              "pkg:github/a/b@" + sha,
		"tj-actions/a.b@v1.0+x_1": "pkg:github/tj-actions/a.b@v1.0%2Bx_1",
	} {
		r, err := parseReference(in)
		if err != nil {
			t.Fatal(err)
		}
		p, err := r.PURL()
		if err != nil || p.ToString() != want {
			t.Errorf("%q: purl %s, %v; want %s", in, p.ToString(), err, want)
		}
	}
}

func TestFixed(t *testing.T) {
	for ref, want := range map[string]bool{
		sha: true, "v4.1.1": true, "4.1.1": true, "refs/tags/v4.1.1": true, "v1.2.3-rc.1": true,
		"v4": false, "v4.1": false, "main": false, sha[:7]: false, "refs/heads/v4.1.1": false,
		"refs/pull/1/head": false, "setup-v1.2.3": false, "20231201": false,
	} {
		if got := (reference{Ref: ref}).fixed(); got != want {
			t.Errorf("fixed(%q) = %v, want %v", ref, got, want)
		}
	}
}

func TestVersionComment(t *testing.T) {
	for in, want := range map[string]string{
		"# v4.1.1": "v4.1.1", "#v4": "v4", "# 4.1.1": "4.1.1", "# tag=v3.0.0": "v3.0.0", "# tag: v3": "v3",
		"# pin@v2": "v2", "# renovate: tag=v2.1": "v2.1", "# ratchet:actions/checkout@v4": "v4", "# @v1": "v1",
		"# v1.2.3-beta.1 (pinned)": "v1.2.3-beta.1", "# v4, see docs": "v4", "# tags/v1.0.0": "v1.0.0",
		"": "", "# main": "", "# 3 retries": "", "# checks out v4": "", "# v4x": "", "# version": "", "# vendored": "",
	} {
		if got := versionComment(in); got != want {
			t.Errorf("versionComment(%q) = %q, want %q", in, got, want)
		}
	}
}
