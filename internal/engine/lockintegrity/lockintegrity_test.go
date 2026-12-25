// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

var testNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

const commit = "0123456789abcdef0123456789abcdef01234567"

// sri and pyHash are well-formed, invented hashes.
var (
	sri    = "sha512-" + strings.Repeat("A", 86) + "=="
	pyHash = "sha256:" + strings.Repeat("0", 64)
)

func TestClassify(t *testing.T) {
	tests := []struct {
		raw, name string
		vcs       bool
		kind      sourceKind
		shown     string
		pin       string
		issue     string
	}{
		{raw: "", kind: sourceNone},
		{raw: "https://registry.npmjs.org/a/-/a-1.0.0.tgz#abc", kind: sourceURL, shown: "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
		{raw: "HTTP://Example.invalid:80/a.tgz", kind: sourceURL, shown: "http://example.invalid/a.tgz"},
		{raw: "git+https://u:p@example.invalid/r.git#" + commit, kind: sourceGit, shown: "https://example.invalid/r.git", pin: pinFull},
		{raw: "git+ssh://git@example.invalid/r.git#0123456", kind: sourceGit, shown: "ssh://example.invalid/r.git", pin: pinAbbreviated},
		{raw: "git+https://example.invalid/r.git#semver:^1", kind: sourceGit, shown: "https://example.invalid/r.git", pin: pinNone},
		{raw: "git+https://example.invalid/r.git@v1.0", kind: sourceGit, shown: "https://example.invalid/r.git", pin: pinNone},
		{raw: "git+https://example.invalid/r.git@" + commit, kind: sourceGit, shown: "https://example.invalid/r.git", pin: pinFull},
		{raw: "git+https://example.invalid/@scope/r#" + commit, kind: sourceGit, shown: "https://example.invalid/@scope/r", pin: pinFull},
		{raw: "git://example.invalid/r", kind: sourceGit, shown: "git://example.invalid/r", pin: pinNone},
		{raw: "git@example.invalid:o/r.git#" + commit, kind: sourceGit, shown: "ssh://example.invalid/o/r.git", pin: pinFull},
		{raw: "github:o/r#0123456", kind: sourceGit, shown: "ssh://github.com/o/r", pin: pinAbbreviated},
		{raw: "github:https://u:secret@example.invalid/r", kind: sourceUnknown, shown: "...@example.invalid/r", issue: "malformed_url"},
		{raw: "https://proxy.invalid/https://u:secret@example.invalid/r", kind: sourceUnknown, shown: "https://...@example.invalid/r", issue: "ambiguous_url"},
		{raw: "https://example.invalid/r.git#main", kind: sourceGit, shown: "https://example.invalid/r.git", pin: pinNone},
		{raw: "https://example.invalid/r", vcs: true, kind: sourceGit, shown: "https://example.invalid/r", pin: pinNone},
		{raw: "https://codeload.github.com/o/r/tar.gz/" + commit, kind: sourceGit, shown: "https://github.com/o/r", pin: pinFull},
		{raw: "https://codeload.github.com/o/r/tar.gz/main", kind: sourceGit, shown: "https://github.com/o/r", pin: pinNone},
		{raw: "https://codeload.github.com:444/o/r/tar.gz/main", kind: sourceURL, shown: "https://codeload.github.com:444/o/r/tar.gz/main"},
		{raw: "file:../a.tgz", kind: sourceLocal, shown: "file:../a.tgz"},
		{raw: "file:///tmp/a.tgz", kind: sourceLocal, shown: "file:///tmp/a.tgz"},
		{raw: "file://server/a.tgz", kind: sourceUnknown, shown: "file://server/a.tgz", issue: issueUnknownScheme},
		{raw: "libs/a", kind: sourceLocal, shown: "libs/a"},
		{raw: "//example.invalid/a.tgz", kind: sourceUnknown, shown: "//example.invalid/a.tgz", issue: "malformed_url"},
		{raw: "ftp://example.invalid/a.tgz", kind: sourceUnknown, shown: "ftp://example.invalid/a.tgz", issue: issueUnknownScheme},
		{raw: "https://registry.npmjs.org./a", kind: sourceUnknown, shown: "https://registry.npmjs.org./a", issue: "unusual_host"},
		{raw: "https://xn--registry.invalid/a", kind: sourceUnknown, shown: "https://xn--registry.invalid/a", issue: "internationalized_host"},
		{raw: `https://example.invalid\@registry.npmjs.org/a`, kind: sourceUnknown, shown: "https://...@registry.npmjs.org/a", issue: "ambiguous_url"},
		{raw: "a@npm:1.0.0", name: "a", kind: sourceImplied},
		{raw: "a@npm:1.0.0::__archiveUrl=https%3A%2F%2Fexample.invalid%2Fa.tgz", name: "a", kind: sourceURL, shown: "https://example.invalid/a.tgz"},
		{raw: "a@npm:1.0.0::__archiveUrl=x&__archiveUrl=y", name: "a", kind: sourceUnknown, shown: "npm:1.0.0::__archiveUrl=x&__archiveUrl=y", issue: "ambiguous_url"},
		{raw: "a@patch:a@npm%3A1.0.0#./a.patch", name: "a", kind: sourceImplied},
		{raw: "@s/a@patch:@s/a@https%3A%2F%2Fexample.invalid%2Fa.tgz#./a.patch", name: "@s/a", kind: sourceURL, shown: "https://example.invalid/a.tgz"},
		{raw: "a@workspace:.", name: "a", kind: sourceLocal, shown: "workspace:."},
	}
	for _, tt := range tests {
		got := classify(tt.raw, tt.name, tt.vcs)
		if got.kind != tt.kind || got.shown != tt.shown || got.pin != tt.pin || got.issue != tt.issue {
			t.Errorf("classify(%q) = kind %d shown %q pin %q issue %q, want %d %q %q %q",
				tt.raw, got.kind, got.shown, got.pin, got.issue, tt.kind, tt.shown, tt.pin, tt.issue)
		}
	}
}

func TestShowHidesCredentials(t *testing.T) {
	for raw, want := range map[string]string{
		"https://bot:secret@h\\x/p":     `https://...@h\x/p`,
		"https://bot:se#cret@h/p":       "https://...",
		"https://bot:se?cret@h/p":       "https://...",
		"https://h/p?token=secret":      "https://h/p",
		"https://h/p?token=secret@more": "https://...",
		"https://h./@scope/p":           "https://h./@scope/p",
		"https://bot:pa/@h/p":           "https://...@h/p",
		"secret@h":                      "...@h",
		"a@b://c":                       "...@b://c",
		"@#://":                         "...@",
		"#://@":                         "...",
	} {
		if got := show(raw); got != want {
			t.Errorf("show(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := show(strings.Repeat("é", 500)); len(got) > maxShown+3 || !strings.HasSuffix(got, "é...") {
		t.Errorf("long source is not cut at a character: %d bytes", len(got))
	}
}

func TestNPMIdentity(t *testing.T) {
	npm := DefaultRegistries(domain.EcosystemNPM)[0]
	private := registryurl.URL{Scheme: "https", Host: "npm.example.invalid", Path: "/repo"}
	tests := []struct {
		base                registryurl.URL
		path, name, version string
		want                identity
	}{
		{npm, "/lodash/-/lodash-4.17.21.tgz", "lodash", "4.17.21", identityMatch},
		{npm, "/@s/a/-/a-1.0.0.tgz", "@s/a", "1.0.0", identityMatch},
		{npm, "/@s%2fa/-/a-1.0.0.tgz", "@s/a", "1.0.0", identityMatch},
		{npm, "/a/-/a-1.0.0.tgz", "a", "1.0.0+build", identityMatch},
		{npm, "/lodash/-/lodash-4.17.20.tgz", "lodash", "4.17.21", identityMismatch},
		{npm, "/lodahs/-/lodahs-4.17.21.tgz", "lodash", "4.17.21", identityMismatch},
		{npm, "/@evil/lodash/-/lodash-4.17.21.tgz", "lodash", "4.17.21", identityMismatch},
		{npm, "/evil/-/lodash-4.17.21.tgz", "lodash", "4.17.21", identityMismatch},
		{npm, "/lodash/-/evil-4.17.21.tgz", "lodash", "4.17.21", identityMismatch},
		{npm, "/x/lodash/-/lodash-4.17.21.tgz", "lodash", "4.17.21", identityMismatch},
		{npm, "/download/lodash", "lodash", "4.17.21", identityMismatch},
		{private, "/repo/a/-/a-1.0.0.tgz", "a", "1.0.0", identityMatch},
		{private, "/repo/sub/a/-/a-1.0.0.tgz", "a", "1.0.0", identityMatch},
		{private, "/repo/@s/a/-/@s/a-1.0.0.tgz", "@s/a", "1.0.0", identityMatch},
		{private, "/repo/@evil/a/-/a-1.0.0.tgz", "a", "1.0.0", identityMismatch},
		{private, "/repo/b/-/b-1.0.0.tgz", "a", "1.0.0", identityMismatch},
		{private, "/repo/download/123", "a", "1.0.0", identityUnknown},
	}
	for _, tt := range tests {
		u := registryurl.URL{Scheme: "https", Host: tt.base.Host, Path: tt.path}
		if got, _ := npmIdentity(u, tt.base, tt.name, tt.version, tt.base == npm); got != tt.want {
			t.Errorf("npmIdentity(%s, %s@%s) = %d, want %d", tt.path, tt.name, tt.version, got, tt.want)
		}
	}
}

func TestPythonIdentity(t *testing.T) {
	tests := []struct {
		file, name, version string
		want                identity
	}{
		{"Foo_Bar-1.0-py3-none-any.whl", "foo-bar", "1.0.0", identityMatch},
		{"foo-1.0-1-py3-none-any.whl", "foo", "1.0", identityMatch},
		{"foo-1.0_local.1-py3-none-any.whl", "foo", "1.0+local.1", identityMatch},
		{"foo-1.0%2Blocal.1-py3-none-any.whl", "foo", "1.0+local.1", identityMatch},
		{"evil-1.0-py3-none-any.whl", "foo", "1.0", identityMismatch},
		{"foo-1.1-py3-none-any.whl", "foo", "1.0", identityMismatch},
		{"foo.whl", "foo", "1.0", identityMismatch},
		{"foo-bar-1.0.tar.gz", "foo.bar", "1.0", identityMatch},
		{"foo-bar-1.0.tar.gz", "foo", "1.0", identityMismatch},
		{"foo-1.1.zip", "foo", "1.0", identityMismatch},
		{"evil-1.0.tar.gz", "foo", "1.0", identityMismatch},
		{"foo1.0.tar.gz", "foo", "1.0", identityUnknown},
		{"foo-1.0.win32.exe", "foo", "1.0", identityUnknown},
	}
	for _, tt := range tests {
		if got := pythonIdentity(tt.file, tt.name, tt.version); got != tt.want {
			t.Errorf("pythonIdentity(%s, %s %s) = %d, want %d", tt.file, tt.name, tt.version, got, tt.want)
		}
	}
}

func pkg(t testing.TB, eco domain.Ecosystem, name, version string, origins ...domain.Origin) domain.Package {
	t.Helper()
	kind, _ := eco.PURLType()
	p, err := domain.NewPackage("pkg:"+kind+"/"+name+"@"+version, name, domain.ScopeProd, domain.RelationshipDirect)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range origins {
		p.Locations = append(p.Locations, o.Location)
	}
	p.Origins = origins
	return *p
}

func at(file string, o domain.Origin) domain.Origin {
	if o.Location.Path == "" {
		o.Location = domain.Location{Path: file, Line: 7}
	}
	return o
}

func check(t *testing.T, in Input) *Result {
	t.Helper()
	res, err := Check(in, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// outcome lists "rule level issue" of the findings and "check reason" of
// the gaps.
func outcome(res *Result) (out []string) {
	for _, f := range res.Findings {
		out = append(out, fmt.Sprintf("%s %s %s", f.RuleID[8:], f.Risk.Level, f.Evidence[0].Facts["issue"]))
	}
	for _, g := range res.Gaps {
		out = append(out, "gap "+g.Check+" "+g.Reason)
	}
	slices.Sort(out)
	return out
}

func TestCheckFormats(t *testing.T) {
	tarball := "https://registry.npmjs.org/a/-/a-1.0.0.tgz"
	wheelURL := "https://files.pythonhosted.org/packages/00/a-1.0.0-py3-none-any.whl"
	wheelHash := "sha256:" + strings.Repeat("0", 64)
	tests := []struct {
		name, file string
		eco        domain.Ecosystem
		origin     domain.Origin
		want       []string
	}{
		{"npm ok", "sub/package-lock.json", domain.EcosystemNPM, domain.Origin{Resolved: tarball, Integrity: sri}, nil},
		{"npm sha1 hash", "package-lock.json", domain.EcosystemNPM, domain.Origin{Resolved: tarball, Integrity: "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="}, nil},
		{"npm no hash", "package-lock.json", domain.EcosystemNPM, domain.Origin{Resolved: tarball}, []string{"004 medium hash_missing"}},
		{"npm empty digest", "package-lock.json", domain.EcosystemNPM, domain.Origin{Resolved: tarball, Integrity: "sha512-"}, []string{"004 medium hash_not_usable"}},
		{"npm nothing recorded", "package-lock.json", domain.EcosystemNPM, domain.Origin{}, []string{"004 medium hash_missing", "gap host not_recorded"}},
		{"npm bundled", "package-lock.json", domain.EcosystemNPM, domain.Origin{Bundled: true}, []string{"gap host bundled", "gap integrity bundled"}},
		{"npm bundled with a source", "package-lock.json", domain.EcosystemNPM, domain.Origin{Bundled: true, Resolved: "https://example.invalid/a.tgz", Integrity: sri}, []string{"001 high host_not_a_registry"}},
		{"npm other port", "package-lock.json", domain.EcosystemNPM, domain.Origin{Resolved: "https://registry.npmjs.org:8443/a/-/a-1.0.0.tgz", Integrity: sri}, []string{"001 high host_not_a_registry"}},
		{"npm insecure git", "package-lock.json", domain.EcosystemNPM, domain.Origin{Resolved: "git://example.invalid/a#" + commit}, []string{"002 medium version_control_source", "003 high unencrypted_transport"}},
		{"npm local", "package-lock.json", domain.EcosystemNPM, domain.Origin{Resolved: "file:a.tgz"}, []string{"gap host local_file", "gap integrity local_file"}},
		{"yarn 1 fragment", "yarn.lock", domain.EcosystemNPM, domain.Origin{Resolved: tarball + "#" + commit}, nil},
		{"yarn 1 short fragment", "yarn.lock", domain.EcosystemNPM, domain.Origin{Resolved: tarball + "#0123456"}, []string{"004 medium hash_missing"}},
		{"berry ok", "yarn.lock", domain.EcosystemNPM, domain.Origin{Resolved: "a@npm:1.0.0", Integrity: "10c0/00"}, []string{"gap host not_recorded"}},
		{"berry platform", "yarn.lock", domain.EcosystemNPM, domain.Origin{Resolved: "a@npm:1.0.0", Conditional: true}, []string{"gap host not_recorded", "gap integrity platform_specific"}},
		{"berry git without checksum", "yarn.lock", domain.EcosystemNPM, domain.Origin{Resolved: "a@https://example.invalid/a.git#commit=" + commit}, []string{"002 medium version_control_source", "004 medium hash_missing"}},
		{"pnpm tarball without hash", "pnpm-lock.yaml", domain.EcosystemNPM, domain.Origin{Resolved: "https://example.invalid/a.tgz"}, []string{"001 high host_not_a_registry", "gap integrity not_recorded"}},
		{"pylock ok", "pylock.toml", domain.EcosystemPyPI, domain.Origin{Artifacts: []domain.Artifact{{URL: wheelURL, File: "a-1.0.0-py3-none-any.whl", Integrity: wheelHash}}}, nil},
		{"named pylock without a hash", "pylock.dev.toml", domain.EcosystemPyPI, domain.Origin{Artifacts: []domain.Artifact{{URL: wheelURL, File: "a-1.0.0-py3-none-any.whl"}}}, []string{"004 medium hash_missing"}},
		{"pixi ok", "pixi.lock", domain.EcosystemPyPI, domain.Origin{Integrity: pyHash, Artifacts: []domain.Artifact{{URL: wheelURL, Integrity: pyHash}}}, nil},
		{"pixi without a hash", "pixi.lock", domain.EcosystemPyPI, domain.Origin{Artifacts: []domain.Artifact{{URL: wheelURL}}}, []string{"004 medium hash_missing"}},
		{"pixi weak hash", "pixi.lock", domain.EcosystemPyPI, domain.Origin{Integrity: "md5:00", Artifacts: []domain.Artifact{{URL: wheelURL, Integrity: "md5:00"}}}, []string{"004 medium hash_not_usable"}},
		{"pixi other package", "pixi.lock", domain.EcosystemPyPI, domain.Origin{Integrity: pyHash, Artifacts: []domain.Artifact{{URL: strings.Replace(wheelURL, "a-1", "b-1", 1), Integrity: pyHash}}}, []string{"006 critical different_package"}},
		{"pixi other index", "pixi.lock", domain.EcosystemPyPI, domain.Origin{Registry: "https://pypi.example.invalid/simple", Integrity: pyHash, Artifacts: []domain.Artifact{{URL: "https://pypi.example.invalid/a-1.0.0.tar.gz", Integrity: pyHash}}}, []string{"005 medium registry_not_configured"}},
		{"pixi URL", "pixi.lock", domain.EcosystemPyPI, domain.Origin{Resolved: wheelURL, Integrity: pyHash}, nil},
		{"pixi URL without a hash", "pixi.lock", domain.EcosystemPyPI, domain.Origin{Resolved: wheelURL}, []string{"gap integrity not_recorded"}},
		{"pixi git", "pixi.lock", domain.EcosystemPyPI, domain.Origin{VCS: true, Resolved: "git+https://example.invalid/a.git?rev=main#" + commit}, []string{"002 medium version_control_source"}},
		{"hatch.toml", "hatch.toml", domain.EcosystemPyPI, domain.Origin{}, []string{"gap all format_not_covered"}},
		{"pixi.toml", "pixi.toml", domain.EcosystemPyPI, domain.Origin{}, []string{"gap all format_not_covered"}},
		{"uv.toml", "uv.toml", domain.EcosystemPyPI, domain.Origin{}, []string{"gap all format_not_covered"}},
		{"tox.ini", "tox.ini", domain.EcosystemPyPI, domain.Origin{}, []string{"gap all format_not_covered"}},
		{"tox.toml", "a/tox.toml", domain.EcosystemPyPI, domain.Origin{}, []string{"gap all format_not_covered"}},
		{"setup.cfg", "setup.cfg", domain.EcosystemPyPI, domain.Origin{}, []string{"gap all format_not_covered"}},
		{"manifest", "package.json", domain.EcosystemNPM, domain.Origin{}, []string{"gap all format_not_covered"}},
		{"go", "go.mod", domain.EcosystemGo, domain.Origin{}, []string{"gap all format_not_covered"}},
		{"cargo ok", "Cargo.lock", domain.EcosystemCratesIO, domain.Origin{Resolved: "registry+https://github.com/rust-lang/crates.io-index", Integrity: "00"}, nil},
		{"cargo sparse", "Cargo.lock", domain.EcosystemCratesIO, domain.Origin{Resolved: "sparse+https://index.crates.io/", Integrity: "00"}, nil},
		{"cargo other repository", "Cargo.lock", domain.EcosystemCratesIO, domain.Origin{Resolved: "registry+https://github.com/evil/crates.io-index", Integrity: "00"}, []string{"005 medium registry_not_configured"}},
		{"cargo unknown", "Cargo.lock", domain.EcosystemCratesIO, domain.Origin{Resolved: "evil+https://example.invalid", Integrity: "00"}, []string{"001 high unknown_scheme"}},
		{"poetry one file without hash", "poetry.lock", domain.EcosystemPyPI, domain.Origin{Artifacts: []domain.Artifact{{File: "a-1.0.0.tar.gz", Integrity: pyHash}, {File: "a-1.0.0-py3-none-any.whl"}}}, []string{"004 medium hash_missing", "gap host not_recorded"}},
		{"uv local index", "uv.lock", domain.EcosystemPyPI, domain.Origin{Registry: "../wheels", Artifacts: []domain.Artifact{{File: "a-1.0.0.tar.gz", Integrity: pyHash}}}, []string{"gap host local_file"}},
		{"uv index with files elsewhere", "uv.lock", domain.EcosystemPyPI, domain.Origin{Registry: "https://pypi.example.invalid/simple", Artifacts: []domain.Artifact{{URL: "https://cdn.example.invalid/a-1.0.0.tar.gz", Integrity: pyHash}}}, []string{"001 high host_not_a_registry", "005 medium registry_not_configured"}},
		{"requirements without hashes", "deps/base.in", domain.EcosystemPyPI, domain.Origin{}, []string{"gap host not_recorded", "gap integrity not_recorded"}},
		{"requirements weak hash", "requirements.txt", domain.EcosystemPyPI, domain.Origin{Integrity: "md5:00"}, []string{"004 medium hash_not_usable", "gap host not_recorded"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := "a"
			if tt.eco == domain.EcosystemGo {
				name = "example.com/a"
			}
			version := "1.0.0"
			if tt.eco == domain.EcosystemGo {
				version = "v1.0.0"
			}
			res := check(t, Input{Packages: []domain.Package{pkg(t, tt.eco, name, version, at(tt.file, tt.origin))}})
			if got := outcome(res); !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCheckConfiguredRegistries(t *testing.T) {
	base, err := registryurl.ParseRegistry("https://npm.example.invalid/repo")
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[domain.Ecosystem][]registryurl.URL{domain.EcosystemNPM: {base}}
	for url, want := range map[string][]string{
		"https://npm.example.invalid/repo/a/-/a-1.0.0.tgz":  nil,
		"https://npm.example.invalid/repo/b/-/b-1.0.0.tgz":  {"006 critical different_package"},
		"https://npm.example.invalid/repo/files/77":         {"gap identity url_shape_unknown"},
		"https://npm.example.invalid/other/a/-/a-1.0.0.tgz": {"001 high host_not_a_registry"},
		// The public registry is not a stranger, but not what the project uses.
		"https://registry.npmjs.org/a/-/a-1.0.0.tgz": {"005 high registry_not_configured"},
	} {
		in := Input{Allowed: allowed, Packages: []domain.Package{pkg(t, domain.EcosystemNPM, "a", "1.0.0",
			at("package-lock.json", domain.Origin{Resolved: url, Integrity: sri}))}}
		if got := outcome(check(t, in)); !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", url, got, want)
		}
	}
}

func TestCheckDeclaredRegistries(t *testing.T) {
	loc := domain.Location{Path: "requirements.txt", Line: 1}
	for _, tt := range []struct {
		kind domain.RegistryKind
		url  string
		want []string
	}{
		{domain.RegistryIndex, "https://pypi.org/simple", nil},
		{domain.RegistryIndex, "https://pypi.org.example.invalid/simple", []string{"005 medium registry_not_configured"}},
		{domain.RegistryIndex, "https://${USER}:${PASS}@pypi.org/simple", nil},
		{domain.RegistryIndex, "https://${HOST}/simple", []string{"gap host environment_variable"}},
		{domain.RegistryIndex, `https://pypi.org\@example.invalid/`, []string{"005 high ambiguous_url"}},
		{domain.RegistryFindLinks, "./wheels", []string{"gap host local_file"}},
		{domain.RegistryFindLinks, "//example.invalid/wheels", []string{"005 high malformed_url"}},
		{domain.RegistryTrustedHost, "pypi.org", []string{"003 high tls_verification_disabled"}},
	} {
		in := Input{Registries: []domain.RegistryRef{{Ecosystem: domain.EcosystemPyPI, Kind: tt.kind, URL: tt.url, Location: loc}}}
		if got := outcome(check(t, in)); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", tt.url, got, tt.want)
		}
	}
}

// One package can be recorded several times; a clean record must not hide a
// tampered one.
func TestCheckEveryRecord(t *testing.T) {
	good := domain.Origin{Resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz", Integrity: sri, Location: domain.Location{Path: "package-lock.json", Line: 3}}
	bad := good
	bad.Resolved, bad.Location.Line = "https://example.invalid/a/-/a-1.0.0.tgz", 9
	again := bad
	again.Location.Line = 12
	other := bad
	other.Location.Path = "web/package-lock.json"
	third := bad
	third.Resolved = "https://example.com/a.tgz"
	res := check(t, Input{Packages: []domain.Package{pkg(t, domain.EcosystemNPM, "a", "1.0.0", good, bad, again, third, other)}})
	if res.Records != 5 || len(res.Findings) != 3 {
		t.Fatalf("%d records, %d findings, want 5 and 3", res.Records, len(res.Findings))
	}
	ids := map[domain.FindingID]bool{}
	merged := 0
	for _, f := range res.Findings {
		ids[f.ID] = true
		if len(f.Evidence) == 2 {
			merged++
		}
	}
	if len(ids) != 3 || merged != 1 {
		t.Errorf("%d distinct IDs, %d merged findings, want 3 and 1", len(ids), merged)
	}

	// The identity does not depend on lines, hashes or the order of input.
	good.Location.Line, bad.Location.Line, again.Location.Line = 30, 90, 120
	res2 := check(t, Input{Packages: []domain.Package{pkg(t, domain.EcosystemNPM, "a", "1.0.0", other, third, again, bad, good)}})
	for _, f := range res2.Findings {
		if !ids[f.ID] {
			t.Errorf("finding ID %s changed", f.ID)
		}
	}
}

func TestCheckRequirements(t *testing.T) {
	res := check(t, Input{Requirements: []domain.Requirement{
		{Ecosystem: domain.EcosystemPyPI, Name: "a", Kind: domain.RequirementVCS, Source: "git+https://example.invalid/a@main", Location: domain.Location{Path: "requirements.txt", Line: 1}},
		{Ecosystem: domain.EcosystemPyPI, Name: "b", Kind: domain.RequirementURL, Source: "https://example.invalid/b.whl", Location: domain.Location{Path: "requirements.txt", Line: 2}},
		{Ecosystem: domain.EcosystemPyPI, Name: "c", Kind: domain.RequirementVCS, Source: "git+https://example.invalid/c", Location: domain.Location{Path: "Pipfile", Line: 2}},
	}})
	want := []string{"001 high host_not_a_registry", "002 high version_control_source", "gap integrity not_recorded"}
	if got := outcome(res); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestDefaultRegistriesIsACopy(t *testing.T) {
	DefaultRegistries(domain.EcosystemNPM)[0].Host = "example.invalid"
	if got := DefaultRegistries(domain.EcosystemNPM)[0].Host; got != "registry.npmjs.org" {
		t.Errorf("defaults changed to %s", got)
	}
}

// FuzzCheck checks that a source is accepted without a remark only when the
// strict parser places it on a default registry, and that a password never
// reaches a finding.
func FuzzCheck(f *testing.F) {
	for _, s := range []string{
		"https://registry.npmjs.org/a/-/a-1.0.0.tgz", "https://registry.npmjs.org@example.invalid/a/-/a-1.0.0.tgz",
		`https://example.invalid\@registry.npmjs.org/a/-/a-1.0.0.tgz`, "git+ssh://git@github.com/o/r.git#" + commit, "github:o/r#main",
		"a@npm:1.0.0::__archiveUrl=https%3A%2F%2Fexample.invalid%2Fa.tgz", "a@patch:a@npm%3A1.0.0#./x.patch",
		"https://bot:SECRETVALUE@example.invalid/a", "https://bot:SECRETVALUE#@example.invalid/a", "https://bot:x?SECRETVALUE@example.invalid/",
		"git@github.com:o/r.git", "file:../a.tgz", "//example.invalid/a.tgz", "@#://",
	} {
		f.Add(s, "package-lock.json")
		f.Add(s, "yarn.lock")
	}
	f.Fuzz(func(t *testing.T, raw, file string) {
		if (domain.Location{Path: file}).Validate() != nil {
			file = "package-lock.json"
		}
		// The secret stands in the user information of whatever URL raw is.
		secret := strings.Replace(raw, "://", "://bot:SECRETVALUE@", 1)
		for _, src := range []string{raw, secret} {
			p := pkg(t, domain.EcosystemNPM, "a", "1.0.0", at(file, domain.Origin{Resolved: src, Integrity: sri}))
			res, err := Check(Input{Packages: []domain.Package{p}}, testNow)
			if err != nil {
				t.Fatalf("%q: %v", src, err)
			}
			if len(res.Findings) == 0 && len(res.Gaps) == 0 {
				target := src
				if strings.HasPrefix(src, "a@") {
					continue // the URL is encoded inside a locator
				}
				u, err := registryurl.Parse(target)
				if err != nil || u.Scheme != "https" || !within(u, defaultRegistries[domain.EcosystemNPM]) {
					t.Fatalf("%q accepted without a remark", src)
				}
			}
			if src != secret || secret == raw || strings.Contains(raw, "SECRETVALUE") {
				continue
			}
			for _, fi := range res.Findings {
				if text := fmt.Sprint(fi.Evidence[0].Facts, fi.Discriminator); strings.Contains(text, "SECRETVALUE") {
					t.Fatalf("%q: secret in %s", src, text)
				}
			}
		}
	})
}

// FuzzCheckPython feeds one URL to every field of the Python and Cargo
// checks: no input may crash them or show its password.
func FuzzCheckPython(f *testing.F) {
	for _, s := range []string{
		"https://pypi.org/simple", "http://pypi.example.invalid:8080/simple", "https://$USER@pypi.org/simple", "https://${HOST}/simple",
		"../wheels", "file:///wheels", "pypi.example.invalid", "git+https://example.invalid/r@main", "registry+https://github.com/rust-lang/crates.io-index",
		"https://files.pythonhosted.org/packages/a-1.0.0-py3-none-any.whl#sha256=00",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		src := strings.Replace(raw, "://", "://bot:SECRETVALUE@", 1)
		loc := domain.Location{Path: "requirements.txt", Line: 1}
		in := Input{Packages: []domain.Package{
			pkg(t, domain.EcosystemPyPI, "a", "1.0.0", at("uv.lock", domain.Origin{Registry: src, Artifacts: []domain.Artifact{{URL: src, Integrity: pyHash}, {File: src}}})),
			pkg(t, domain.EcosystemPyPI, "b", "1.0.0", at("poetry.lock", domain.Origin{Resolved: src, VCS: true})),
			pkg(t, domain.EcosystemCratesIO, "a", "1.0.0", at("Cargo.lock", domain.Origin{Resolved: src})),
		}}
		for _, kind := range []domain.RegistryKind{domain.RegistryIndex, domain.RegistryFindLinks, domain.RegistryTrustedHost} {
			in.Registries = append(in.Registries, domain.RegistryRef{Ecosystem: domain.EcosystemPyPI, Kind: kind, URL: src, Location: loc})
		}
		for _, kind := range []domain.RequirementKind{domain.RequirementVCS, domain.RequirementURL} {
			in.Requirements = append(in.Requirements, domain.Requirement{Ecosystem: domain.EcosystemPyPI, Name: "c", Kind: kind, Source: src, Location: loc})
		}
		res, err := Check(in, testNow)
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if src == raw || strings.Contains(raw, "SECRETVALUE") {
			return
		}
		for _, fi := range res.Findings {
			for _, e := range fi.Evidence {
				if text := fmt.Sprint(e.Facts, fi.Discriminator); strings.Contains(text, "SECRETVALUE") {
					t.Fatalf("%q: secret in %s", src, text)
				}
			}
		}
	})
}

func TestCheckIsDeterministic(t *testing.T) {
	in := Input{Packages: []domain.Package{
		pkg(t, domain.EcosystemNPM, "a", "1.0.0", at("yarn.lock", domain.Origin{Resolved: "http://example.invalid/a.tgz"})),
		pkg(t, domain.EcosystemNPM, "b", "1.0.0", at("yarn.lock", domain.Origin{Resolved: "http://example.invalid/b.tgz"})),
	}}
	first := check(t, in)
	slices.Reverse(in.Packages)
	if again := check(t, in); !reflect.DeepEqual(first, again) {
		t.Error("the result depends on the order of the packages")
	}
}
