// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"fmt"
	"slices"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// describe lists "name|registry|resolved|vcs|integrity|artifacts" of every
// origin.
func describe(res *domain.ParseResult) []string {
	var out []string
	for _, key := range res.Graph.Keys() {
		p, _ := res.Graph.Package(key)
		for _, o := range p.Origins {
			out = append(out, fmt.Sprintf("%s|%s|%s|%v|%s|%v", p.Name, o.Registry, o.Resolved, o.VCS, o.Integrity, o.Artifacts))
		}
	}
	slices.Sort(out)
	return out
}

func TestOrigins(t *testing.T) {
	tests := []struct {
		name, file, data string
		want             []string
	}{
		{"uv", "uv.lock", `version = 1
[[package]]
name = "a"
version = "1.0"
source = { registry = "https://u:p@pypi.example.invalid/simple" }
sdist = { url = "https://files.example.invalid/a-1.0.tar.gz", hash = "sha256:00", size = 1 }
wheels = [
    { url = "https://files.example.invalid/a-1.0-py3-none-any.whl", size = 1 },
]
`, []string{"a|https://u:p@pypi.example.invalid/simple||false||[{https://files.example.invalid/a-1.0.tar.gz  sha256:00} {https://files.example.invalid/a-1.0-py3-none-any.whl  }]"}},
		{"poetry", "poetry.lock", `[[package]]
name = "a"
version = "1.0"
optional = false
python-versions = "*"
groups = ["main"]
files = [
    {file = "a-1.0.tar.gz", hash = "sha256:00"},
]

[package.source]
type = "legacy"
url = "https://pypi.example.invalid/simple"
reference = "mirror"

[metadata]
lock-version = "2.1"
python-versions = "*"
content-hash = "00"
`, []string{"a|https://pypi.example.invalid/simple||false||[{ a-1.0.tar.gz sha256:00}]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := describe(mustParse(t, map[string]string{tt.file: tt.data}, tt.file))
			if !slices.Equal(got, tt.want) {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestDeclaredRegistries(t *testing.T) {
	res := mustParse(t, map[string]string{"requirements.txt": `--index-url https://pypi.example.invalid/simple
--extra-index-url=https://extra.example.invalid/simple
--find-links ./wheels
--trusted-host pypi.example.invalid
a==1.0
`}, "requirements.txt")
	var got []string
	for _, r := range res.Registries {
		got = append(got, fmt.Sprintf("%d %s %s", r.Location.Line, r.Kind, r.URL))
	}
	want := []string{
		"1 index https://pypi.example.invalid/simple", "2 extra_index https://extra.example.invalid/simple",
		"3 find_links ./wheels", "4 trusted_host pypi.example.invalid",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}

	res = mustParse(t, map[string]string{"Pipfile.lock": `{"_meta":{"pipfile-spec":6,"sources":[
		{"name":"a","url":"https://pypi.org/simple","verify_ssl":true},
		{"name":"b","url":"https://b.example.invalid/simple","verify_ssl":false}]},"default":{},"develop":{}}`}, "Pipfile.lock")
	got = nil
	for _, r := range res.Registries {
		got = append(got, string(r.Kind)+" "+r.URL)
	}
	if len(got) != 3 || !slices.Contains(got, "index https://b.example.invalid/simple") || res.Registries[len(got)-1].Kind != domain.RegistryTrustedHost {
		t.Errorf("Pipfile.lock registries = %q", got)
	}
}

// pip applies the index options of every included file to the whole run.
func TestRegistriesCoverIncludedFiles(t *testing.T) {
	res := mustParse(t, map[string]string{
		"requirements.txt": "--extra-index-url https://a.example.invalid/simple\n--extra-index-url https://a.example.invalid/simple\n-r sub/base.txt\n",
		"sub/base.txt":     "--index-url https://b.example.invalid/simple\n--find-links ./wheels\na\n",
	}, "requirements.txt")
	var got []string
	for _, r := range res.Registries {
		if r.Covers != "" {
			got = append(got, fmt.Sprintf("%s:%d %s covers %s", r.Location.Path, r.Location.Line, r.Kind, r.Covers))
		}
	}
	want := []string{"requirements.txt:1 extra_index covers sub/base.txt", "sub/base.txt:1 index covers requirements.txt"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestPipfileLockIndex(t *testing.T) {
	res := mustParse(t, map[string]string{"Pipfile.lock": `{"_meta":{"pipfile-spec":6,"sources":[
		{"name":"a","url":"https://a.example.invalid/simple"},{"name":"d","url":"https://d1.example.invalid"},{"name":"d","url":"https://d2.example.invalid"}]},
		"default":{"p":{"version":"==1","index":"a"},"q":{"version":"==1"},"r":{"version":"==1","index":"x"},"s":{"version":"==1","index":"d"}},"develop":{}}`}, "Pipfile.lock")
	var got []string
	for _, key := range res.Graph.Keys() {
		p, _ := res.Graph.Package(key)
		got = append(got, p.Name+" "+p.Origins[0].Index)
	}
	if want := []string{"p https://a.example.invalid/simple", "q ", "r ", "s "}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
