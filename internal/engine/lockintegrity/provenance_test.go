// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestSourceOf(t *testing.T) {
	const (
		npm   = domain.EcosystemNPM
		pypi  = domain.EcosystemPyPI
		cargo = domain.EcosystemCratesIO
		sha   = "0123456789abcdef0123456789abcdef01234567"
	)
	files := func(urls ...string) []domain.Artifact {
		var out []domain.Artifact
		for _, u := range urls {
			out = append(out, domain.Artifact{URL: u})
		}
		return out
	}
	const publicFile = "https://files.pythonhosted.org/packages/a/demo-1.0.whl"
	for _, tt := range []struct {
		name  string
		eco   domain.Ecosystem
		file  string
		o     domain.Origin
		kind  SourceKind
		shown string
	}{
		{"cargo registry", cargo, "Cargo.lock", domain.Origin{Resolved: "registry+https://github.com/rust-lang/crates.io-index"}, SourcePublic, ""},
		{"cargo sparse", cargo, "Cargo.lock", domain.Origin{Resolved: "sparse+https://index.crates.io/"}, SourcePublic, ""},
		{"cargo other registry", cargo, "Cargo.lock", domain.Origin{Resolved: "sparse+https://u:secret@crates.example.invalid/index/?t=secret"}, SourceOtherHost, "https://crates.example.invalid/index/"},
		{"cargo git", cargo, "Cargo.lock", domain.Origin{Resolved: "git+https://user:secret@github.com/a/b?rev=x#" + sha}, SourceVCS, "https://github.com/a/b"},
		{"cargo git of the index host", cargo, "Cargo.lock", domain.Origin{Resolved: "git+https://github.com/rust-lang/crates.io-index#" + sha}, SourceVCS, "https://github.com/rust-lang/crates.io-index"},
		{"cargo no source", cargo, "Cargo.lock", domain.Origin{}, SourcePublic, ""},
		{"cargo manifest", cargo, "Cargo.toml", domain.Origin{}, SourcePublic, ""},

		{"npm registry", npm, "package-lock.json", domain.Origin{Resolved: "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"}, SourcePublic, ""},
		{"npm mirror", npm, "package-lock.json", domain.Origin{Resolved: "https://registry.npmmirror.com/demo/-/demo-1.0.0.tgz"}, SourcePublic, ""},
		{"npm look-alike", npm, "package-lock.json", domain.Origin{Resolved: "https://registry.npmjs.org.example.invalid/demo/-/demo-1.0.0.tgz"}, SourceOtherHost, "https://registry.npmjs.org.example.invalid/demo/-/demo-1.0.0.tgz"},
		{"npm git", npm, "package-lock.json", domain.Origin{Resolved: "git+ssh://git@github.com/a/b.git#" + sha}, SourceVCS, "ssh://github.com/a/b.git"},
		{"npm forge archive", npm, "yarn.lock", domain.Origin{Resolved: "https://codeload.github.com/a/b/tar.gz/" + sha}, SourceVCS, "https://github.com/a/b"},
		{"npm local", npm, "package-lock.json", domain.Origin{Resolved: "file:vendor/demo.tgz"}, SourceLocal, "file:vendor/demo.tgz"},
		{"npm bundled", npm, "package-lock.json", domain.Origin{Bundled: true}, SourcePublic, ""},
		{"yarn 2 registry", npm, "yarn.lock", domain.Origin{Resolved: "demo@npm:1.0.0"}, SourcePublic, ""},
		{"yarn 2 archive", npm, "yarn.lock", domain.Origin{Resolved: "demo@npm:1.0.0::__archiveUrl=https%3A%2F%2Fnpm.example.invalid%2Fdemo.tgz"}, SourceOtherHost, "https://npm.example.invalid/demo.tgz"},
		{"unknown scheme", npm, "package-lock.json", domain.Origin{Resolved: "ftp://registry.npmjs.org/demo.tgz"}, SourceUnreadable, "ftp://registry.npmjs.org/demo.tgz"},

		{"pypi index", pypi, "uv.lock", domain.Origin{Registry: "https://pypi.org/simple"}, SourcePublic, ""},
		{"pypi mirror", pypi, "poetry.lock", domain.Origin{Registry: "https://pypi.tuna.tsinghua.edu.cn/simple"}, SourcePublic, ""},
		{"pypi test index", pypi, "uv.lock", domain.Origin{Registry: "https://test.pypi.org/simple"}, SourceOtherHost, "https://test.pypi.org/simple"},
		{"pypi private index", pypi, "uv.lock", domain.Origin{Registry: "https://u:secret@pypi.example.invalid/simple"}, SourceOtherHost, "https://pypi.example.invalid/simple"},
		{"private index, public files", pypi, "uv.lock", domain.Origin{Registry: "https://pypi.example.invalid/simple", Artifacts: files(publicFile)}, SourcePublic, ""},
		{"private index, one public file", pypi, "uv.lock", domain.Origin{Registry: "https://pypi.example.invalid/simple",
			Artifacts: files(publicFile, "https://pypi.example.invalid/demo-1.0.tar.gz")}, SourceOtherHost, "https://pypi.example.invalid/simple"},
		{"private index, file without URL", pypi, "poetry.lock", domain.Origin{Registry: "https://pypi.example.invalid/simple",
			Artifacts: []domain.Artifact{{URL: publicFile}, {File: "demo-1.0.tar.gz"}}}, SourceOtherHost, "https://pypi.example.invalid/simple"},
		{"public index, other file", pypi, "uv.lock", domain.Origin{Registry: "https://pypi.org/simple", Artifacts: files("https://evil.example.invalid/demo.whl")}, SourceOtherHost, "https://evil.example.invalid/demo.whl"},
		{"index from the environment", pypi, "Pipfile.lock", domain.Origin{Index: "https://$HOST/simple"}, SourceUnreadable, "https://$HOST/simple"},
		{"local index", pypi, "uv.lock", domain.Origin{Registry: "./wheels"}, SourceLocal, "./wheels"},
		{"pypi git", pypi, "uv.lock", domain.Origin{VCS: true, Resolved: "git+https://github.com/a/b#" + sha}, SourceVCS, "https://github.com/a/b"},
		{"pypi URL", pypi, "requirements.txt", domain.Origin{Resolved: "https://example.invalid/demo-1.0.whl"}, SourceOtherHost, "https://example.invalid/demo-1.0.whl"},
		{"no record", pypi, "requirements.txt", domain.Origin{}, SourcePublic, ""},

		{"action", domain.EcosystemGitHubActions, ".github/workflows/a.yml", domain.Origin{Resolved: "a/b@v1", VCS: true}, SourcePublic, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.o.Location = domain.Location{Path: tt.file}
			got := (*Sources)(nil).Of(&domain.Package{Ecosystem: tt.eco, Name: "demo", Version: "1.0.0"}, &tt.o)
			if got.Kind != tt.kind || got.Shown != tt.shown {
				t.Errorf("got %+v, want {%s %s}", got, tt.kind, tt.shown)
			}
			if strings.Contains(got.Shown, "secret") {
				t.Errorf("credentials shown: %s", got.Shown)
			}
		})
	}
}

// Whatever a file records, only a source that is read as a public one
// counts as public, others are named, and credentials stay out of it.
func FuzzSourceOf(f *testing.F) {
	for _, s := range []string{
		"https://registry.npmjs.org/a/-/a-1.0.0.tgz", "demo@npm:1.0.0", "https://u:SECRETVALUE@example.invalid/simple", "$X", "@#://",
		"registry+https://github.com/rust-lang/crates.io-index", "sparse+https://u:SECRETVALUE@example.invalid/", "file:a", "", "#0",
		"git+ssh://u:SECRETVALUE@example.invalid/a.git", `https://u:SECRETVALUE\@x/`, "https://https://u:SECRETVALUE@pypi.org/simple",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		for _, ff := range []struct {
			eco  domain.Ecosystem
			file string
		}{
			{domain.EcosystemNPM, "package-lock.json"}, {domain.EcosystemNPM, "yarn.lock"}, {domain.EcosystemPyPI, "uv.lock"},
			{domain.EcosystemPyPI, "requirements.txt"}, {domain.EcosystemCratesIO, "Cargo.lock"},
		} {
			for _, o := range []domain.Origin{{Resolved: raw}, {Registry: raw}, {Artifacts: []domain.Artifact{{URL: raw}}}, {Resolved: raw, VCS: true}} {
				o.Location = domain.Location{Path: ff.file}
				s := (*Sources)(nil).Of(&domain.Package{Ecosystem: ff.eco, Name: "demo", Version: "1.0.0"}, &o)
				if (s.Kind == SourcePublic) != (s.Shown == "") {
					t.Fatalf("%s %+v: %+v", ff.file, o, s)
				}
				if strings.Contains(s.Shown, "u:SECRETVALUE@") {
					t.Fatalf("secret in %q", s.Shown)
				}
			}
		}
	})
}
