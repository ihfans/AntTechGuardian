// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/pkgpattern"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

func patterns(t testing.TB, eco domain.Ecosystem, raws ...string) (out []pkgpattern.Pattern) {
	t.Helper()
	for _, raw := range raws {
		p, err := pkgpattern.Parse(eco, raw)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func confuse(t testing.TB, in ConfusionInput) *ConfusionResult {
	t.Helper()
	res, err := CheckConfusion(in, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(res.Gaps) + res.Private + res.Other; got > res.Records {
		t.Errorf("%d records, but %d accounted for", res.Records, got)
	}
	return res
}

// verdictOf describes the outcome of an input with one record.
func verdictOf(t testing.TB, in ConfusionInput) string {
	t.Helper()
	res := confuse(t, in)
	if res.Records != 1 {
		return fmt.Sprintf("%d records", res.Records)
	}
	switch {
	case len(res.Findings) == 1:
		f := res.Findings[0]
		return fmt.Sprintf("%s %s %s", f.RuleID, f.Risk.Level, f.Evidence[0].Facts["issue"])
	case len(res.Gaps) == 1:
		return "gap " + res.Gaps[0].Reason
	case res.Private == 1:
		return "private"
	case res.Other == 1:
		return "other"
	}
	return "nothing"
}

func allowed(eco domain.Ecosystem, hosts ...string) map[domain.Ecosystem][]registryurl.URL {
	m := map[domain.Ecosystem][]registryurl.URL{}
	for _, h := range hosts {
		m[eco] = append(m[eco], registryurl.URL{Scheme: "https", Host: h})
	}
	return m
}

const (
	wantPublic   = "AG-DEPCONF-001 high public_registry"
	wantSearched = "AG-DEPCONF-002 high public_registry_searched"
	wantImplied  = "AG-DEPCONF-002 high default_index_searched"
)

func TestConfusionPackages(t *testing.T) {
	npm, pypi, cargo := domain.EcosystemNPM, domain.EcosystemPyPI, domain.EcosystemCratesIO
	tests := []struct {
		name string
		eco  domain.Ecosystem
		pkg  string
		file string
		o    domain.Origin
		want string
	}{
		{"npm public", npm, "acme-a", "package-lock.json", domain.Origin{Resolved: "https://registry.npmjs.org/acme-a/-/acme-a-1.0.0.tgz"}, wantPublic},
		{"plain http and upper case", npm, "acme-a", "package-lock.json", domain.Origin{Resolved: "HTTP://Registry.NPMJS.org/acme-a/-/acme-a-1.0.0.tgz"}, wantPublic},
		{"public mirror that is configured", npm, "acme-a", "yarn.lock", domain.Origin{Resolved: "https://registry.npmmirror.com/acme-a/-/acme-a-1.0.0.tgz"}, wantPublic},
		{"npm private", npm, "acme-a", "package-lock.json", domain.Origin{Resolved: "https://private.example.invalid/acme-a/-/acme-a-1.0.0.tgz"}, "private"},
		{"npm unknown host", npm, "acme-a", "package-lock.json", domain.Origin{Resolved: "https://registry.npmjs.org.example.invalid/a.tgz"}, "gap registry_not_configured"},
		{"npm unreadable", npm, "acme-a", "package-lock.json", domain.Origin{Resolved: `https://private.example.invalid\@registry.npmjs.org/a.tgz`}, "gap source_unreadable"},
		{"npm not recorded", npm, "acme-a", "package-lock.json", domain.Origin{}, "gap not_recorded"},
		{"npm bundled", npm, "acme-a", "package-lock.json", domain.Origin{Bundled: true}, "gap bundled"},
		{"npm git", npm, "acme-a", "package-lock.json", domain.Origin{Resolved: "git+ssh://git@example.invalid/a.git#" + commit}, "other"},
		{"npm file", npm, "acme-a", "package-lock.json", domain.Origin{Resolved: "file:../a.tgz"}, "other"},
		{"npm manifest", npm, "acme-a", "package.json", domain.Origin{}, "gap manifest"},
		{"other name", npm, "acmea", "package-lock.json", domain.Origin{Resolved: "https://registry.npmjs.org/acmea/-/acmea-1.0.0.tgz"}, "0 records"},
		{"yarn 2 implied", npm, "acme-a", "yarn.lock", domain.Origin{Resolved: "acme-a@npm:1.0.0"}, "gap not_recorded"},
		{"yarn 2 archive", npm, "acme-a", "yarn.lock", domain.Origin{Resolved: "acme-a@npm:1.0.0::__archiveUrl=https%3A%2F%2Fregistry.npmjs.org%2Facme-a%2F-%2Facme-a-1.0.0.tgz"}, wantPublic},
		{"pnpm", npm, "acme-a", "pnpm-lock.yaml", domain.Origin{Integrity: sri}, "gap not_recorded"},
		{"bun", npm, "acme-a", "bun.lock", domain.Origin{Integrity: sri}, "gap not_recorded"},
		{"uv public", pypi, "acme-a", "uv.lock", domain.Origin{Registry: "https://pypi.org/simple"}, wantPublic},
		{"uv private", pypi, "acme-a", "uv.lock", domain.Origin{Registry: "https://private.example.invalid/simple"}, "private"},
		{"uv private index with public files", pypi, "acme-a", "uv.lock", domain.Origin{
			Registry:  "https://private.example.invalid/simple",
			Artifacts: []domain.Artifact{{URL: "https://files.pythonhosted.org/packages/acme_a-1.0.0.tar.gz"}},
		}, wantPublic},
		{"uv local index", pypi, "acme-a", "uv.lock", domain.Origin{Registry: "./wheels"}, "other"},
		{"poetry", pypi, "acme-a", "poetry.lock", domain.Origin{Artifacts: []domain.Artifact{{File: "acme_a-1.0.0.tar.gz"}}}, "gap not_recorded"},
		{"pdm static url", pypi, "acme-a", "pdm.lock", domain.Origin{Artifacts: []domain.Artifact{{URL: "https://files.pythonhosted.org/acme_a-1.0.0.tar.gz"}}}, wantPublic},
		{"pypi environment", pypi, "acme-a", "uv.lock", domain.Origin{Registry: "https://${HOST}/simple"}, "gap environment_variable"},
		{"cargo git index", cargo, "acme-a", "Cargo.lock", domain.Origin{Resolved: "registry+https://github.com/rust-lang/crates.io-index"}, wantPublic},
		{"cargo sparse index", cargo, "acme_a", "Cargo.lock", domain.Origin{Resolved: "sparse+https://index.crates.io/"}, wantPublic},
		{"cargo private", cargo, "acme-a", "Cargo.lock", domain.Origin{Resolved: "sparse+https://private.example.invalid/index/"}, "private"},
		{"cargo other github repository", cargo, "acme-a", "Cargo.lock", domain.Origin{Resolved: "registry+https://github.com/acme/index"}, "gap registry_not_configured"},
		{"cargo workspace", cargo, "acme-a", "Cargo.lock", domain.Origin{}, "other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := ConfusionInput{Internal: patterns(t, tt.eco, "acme-*")}
			in.Packages = []domain.Package{pkg(t, tt.eco, tt.pkg, "1.0.0", at(tt.file, tt.o))}
			in.Allowed = allowed(tt.eco, "private.example.invalid", "registry.npmmirror.com")
			if got := verdictOf(t, in); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestConfusionDeclaredIndexes(t *testing.T) {
	const (
		main, extra = domain.RegistryIndex, domain.RegistryExtraIndex
		private     = "https://private.example.invalid/simple"
		unknown     = "https://unknown.example.invalid/simple"
		pub         = "https://pypi.org/simple"
	)
	ref := func(kind domain.RegistryKind, url string) domain.RegistryRef {
		return domain.RegistryRef{Ecosystem: domain.EcosystemPyPI, Kind: kind, URL: url, Location: domain.Location{Path: "requirements.txt", Line: 1}}
	}
	covering := func(r domain.RegistryRef, file string) domain.RegistryRef {
		r.Location.Path, r.Covers = "other.txt", file
		return r
	}
	tests := []struct {
		name string
		refs []domain.RegistryRef
		hash bool
		want string
	}{
		{"none", nil, false, "gap not_recorded"},
		{"private", []domain.RegistryRef{ref(main, private)}, false, "private"},
		{"public", []domain.RegistryRef{ref(main, pub)}, false, wantPublic},
		{"unknown", []domain.RegistryRef{ref(main, unknown)}, false, "gap registry_not_configured"},
		{"private and unknown", []domain.RegistryRef{ref(main, private), ref(extra, unknown)}, false, "gap registry_not_configured"},
		{"public and private", []domain.RegistryRef{ref(main, pub), ref(extra, private)}, false, wantSearched},
		{"private and public", []domain.RegistryRef{ref(main, private), ref(extra, pub)}, false, wantSearched},
		{"public and unknown", []domain.RegistryRef{ref(main, pub), ref(extra, unknown)}, false, wantSearched},
		{"only extra", []domain.RegistryRef{ref(extra, private)}, false, wantImplied},
		{"only extra with hash", []domain.RegistryRef{ref(extra, private)}, true, wantImplied},
		{"only extra, public", []domain.RegistryRef{ref(extra, pub)}, false, wantPublic},
		{"variable host", []domain.RegistryRef{ref(main, "https://$HOST/simple")}, false, "gap environment_variable"},
		{"variable password", []domain.RegistryRef{ref(main, "https://u:$PW@private.example.invalid/simple")}, false, "private"},
		{"local", []domain.RegistryRef{ref(main, "file:///srv/simple")}, false, "other"},
		{"find-links", []domain.RegistryRef{ref(domain.RegistryFindLinks, pub)}, false, "gap not_recorded"},
		{"included", []domain.RegistryRef{covering(ref(extra, private), "requirements.txt")}, false, wantImplied},
		{"another file", []domain.RegistryRef{covering(ref(extra, private), "x.txt")}, false, "gap not_recorded"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := ConfusionInput{Internal: patterns(t, domain.EcosystemPyPI, "acme-*")}
			in.Registries, in.Allowed = tt.refs, allowed(domain.EcosystemPyPI, "private.example.invalid")
			o := domain.Origin{}
			var hashes []string
			if tt.hash {
				o.Integrity, hashes = pyHash, []string{pyHash}
			}
			in.Packages = []domain.Package{pkg(t, domain.EcosystemPyPI, "Acme.A", "1.0.0", at("requirements.txt", o))}
			if got := verdictOf(t, in); got != tt.want {
				t.Errorf("pinned: got %q, want %q", got, tt.want)
			}
			// The same for a requirement without a version.
			in.Packages = nil
			in.Requirements = []domain.Requirement{{
				Ecosystem: domain.EcosystemPyPI, Name: "acme_a", Kind: domain.RequirementRegistry, Hashes: hashes,
				Location: domain.Location{Path: "requirements.txt", Line: 7},
			}}
			if got := verdictOf(t, in); got != tt.want {
				t.Errorf("unpinned: got %q, want %q", got, tt.want)
			}
		})
	}
}

// An entry of Pipfile.lock that names its source is judged by that source.
func TestConfusionSelectedIndex(t *testing.T) {
	loc := domain.Location{Path: "Pipfile.lock"}
	in := ConfusionInput{Internal: patterns(t, domain.EcosystemPyPI, "acme-*")}
	in.Allowed = allowed(domain.EcosystemPyPI, "private.example.invalid")
	for _, u := range []string{"https://pypi.org/simple", "https://private.example.invalid/simple"} {
		in.Registries = append(in.Registries, domain.RegistryRef{Ecosystem: domain.EcosystemPyPI, Kind: domain.RegistryIndex, URL: u, Location: loc})
	}
	for index, want := range map[string]string{
		"": wantSearched, "https://pypi.org/simple": wantPublic, "https://private.example.invalid/simple": "private",
	} {
		in.Packages = []domain.Package{pkg(t, domain.EcosystemPyPI, "acme-a", "1.0.0", at("Pipfile.lock", domain.Origin{Index: index}))}
		if got := verdictOf(t, in); got != want {
			t.Errorf("index %q: got %q, want %q", index, got, want)
		}
	}
}

func TestConfusionRequirementKinds(t *testing.T) {
	for _, tt := range []struct {
		kind            domain.RequirementKind
		file, src, want string
	}{
		{domain.RequirementPath, "requirements.txt", "./a", "other"},
		{domain.RequirementVCS, "requirements.txt", "git+https://example.invalid/a.git", "other"},
		{domain.RequirementURL, "requirements.txt", "https://files.pythonhosted.org/a-1.0.whl", wantPublic},
		{domain.RequirementURL, "requirements.txt", "https://example.invalid/a-1.0.whl", "gap registry_not_configured"},
		{domain.RequirementRegistry, "Pipfile", "", "gap manifest"},
	} {
		in := ConfusionInput{Internal: patterns(t, domain.EcosystemPyPI, "acme-a")}
		in.Requirements = []domain.Requirement{{
			Ecosystem: domain.EcosystemPyPI, Name: "acme-a", Kind: tt.kind, Source: tt.src, Location: domain.Location{Path: tt.file, Line: 1},
		}}
		if got := verdictOf(t, in); got != tt.want {
			t.Errorf("%s %s: got %q, want %q", tt.kind, tt.src, got, tt.want)
		}
	}
}

// A manifest can say which registries are asked for a dependency.
func TestConfusionManifestRegistries(t *testing.T) {
	const pypi, corp, other = "https://pypi.org/simple", "https://private.example.invalid/simple", "https://other.example.invalid/simple"
	searched := RuleSearched + " high " + issueSearched
	for _, tt := range []struct {
		regs []string
		want string
	}{
		{nil, "gap manifest"},
		{[]string{""}, "gap manifest"},
		{[]string{pypi}, wantPublic},
		{[]string{"", pypi}, wantPublic},
		{[]string{corp}, "private"},
		{[]string{"", corp}, "gap manifest"},
		{[]string{corp, pypi}, searched},
		{[]string{other}, "gap registry_not_configured"},
		{[]string{corp, other}, "gap registry_not_configured"},
		{[]string{"$"}, "gap " + GapEnvironment},
		{[]string{"file:///"}, "other"},
	} {
		req := domain.Requirement{
			Ecosystem: domain.EcosystemPyPI, Name: "acme-a", Kind: domain.RequirementRegistry, Registries: tt.regs, Location: domain.Location{Path: "Pipfile"},
		}
		in := ConfusionInput{Internal: patterns(t, domain.EcosystemPyPI, "acme-a")}
		in.Allowed = allowed(domain.EcosystemPyPI, "private.example.invalid")
		in.Requirements = []domain.Requirement{req}
		if got := verdictOf(t, in); got != tt.want {
			t.Errorf("range, %q: got %q, want %q", tt.regs, got, tt.want)
		}
		// The same for a pinned version, which is a package.
		in.Packages = []domain.Package{pkg(t, domain.EcosystemPyPI, "acme-a", "1.0.0", at("Pipfile", domain.Origin{}))}
		in.Requirements[0].Package = in.Packages[0].Key()
		if got := verdictOf(t, in); got != tt.want {
			t.Errorf("pinned, %q: got %q, want %q", tt.regs, got, tt.want)
		}
		// What another manifest says does not count.
		in.Requirements[0].Location.Path = "other/Pipfile"
		if got := verdictOf(t, in); got != "gap manifest" {
			t.Errorf("another file, %q: got %q", tt.regs, got)
		}
	}
}

func TestConfusionResult(t *testing.T) {
	npm := domain.EcosystemNPM
	public := func(line int) domain.Origin {
		return domain.Origin{Location: domain.Location{Path: "yarn.lock", Line: line}, Resolved: "https://registry.yarnpkg.com/@acme/ui/-/ui-1.0.0.tgz"}
	}
	in := ConfusionInput{Internal: patterns(t, npm, "@acme", "@acme/ui", "@amce")}
	in.Packages = []domain.Package{
		pkg(t, npm, "%40acme/ui", "1.0.0", public(3), public(9)),
		pkg(t, npm, "%40acme/ui", "2.0.0", at("yarn.lock", domain.Origin{})),
	}
	for i := range in.Packages {
		in.Packages[i].Name = "@acme/ui"
	}
	res := confuse(t, in)
	if len(res.Findings) != 1 || len(res.Findings[0].Evidence) != 2 || len(res.Gaps) != 1 || res.Records != 3 {
		t.Fatalf("result = %+v", res)
	}
	f := res.Findings[0]
	if f.Risk.Model != ConfusionModel || f.Evidence[0].Source != confusionSource || f.Evidence[0].Facts["pattern"] != "@acme/ui" {
		t.Errorf("finding = %+v", f)
	}
	var names []int
	for _, p := range res.Patterns {
		names = append(names, p.Names)
	}
	if !slices.Equal(names, []int{1, 1, 0}) {
		t.Errorf("names per pattern = %v", names)
	}
	// Another host of the public registry, another line and another pattern
	// keep the identity.
	in.Internal = in.Internal[:1]
	in.Packages[0].Origins = []domain.Origin{at("yarn.lock", domain.Origin{Resolved: "https://registry.npmjs.org/@acme/ui/-/ui-1.0.0.tgz"})}
	if again := confuse(t, in); again.Findings[0].ID != f.ID {
		t.Error("the identity changed")
	}
	slices.Reverse(in.Packages)
	first := confuse(t, in)
	slices.Reverse(in.Packages)
	if !reflect.DeepEqual(first, confuse(t, in)) {
		t.Error("the result depends on the order of the packages")
	}
	if res := confuse(t, ConfusionInput{Input: in.Input}); res.Records != 0 {
		t.Errorf("without declarations: %+v", res)
	}
}

// Whatever a file records, an internal package is reported or accounted
// for, and credentials stay out of the result.
func FuzzConfusion(f *testing.F) {
	for _, s := range []string{
		"https://registry.npmjs.org/a/-/a-1.0.0.tgz", "acme-a@npm:1.0.0", "https://u:SECRETVALUE@pypi.org/simple", "$X", "@#://",
		"registry+https://github.com/rust-lang/crates.io-index", `https://u:SECRETVALUE\@x/`, "file:a",
		"https://https://u:SECRETVALUE@pypi.org/simple", "https://ups//u:SECRETVALUE@pypi.org/simple",
	} {
		f.Add(s, s, true)
	}
	files := []struct {
		eco  domain.Ecosystem
		file string
	}{
		{domain.EcosystemNPM, "package-lock.json"}, {domain.EcosystemNPM, "yarn.lock"}, {domain.EcosystemPyPI, "uv.lock"},
		{domain.EcosystemPyPI, "requirements.txt"}, {domain.EcosystemCratesIO, "Cargo.lock"},
	}
	f.Fuzz(func(t *testing.T, source, index string, extra bool) {
		hide := strings.NewReplacer("u:p@", "u:SECRETVALUE@")
		source, index = hide.Replace(source), hide.Replace(index)
		kind := domain.RegistryIndex
		if extra {
			kind = domain.RegistryExtraIndex
		}
		for _, ff := range files {
			for _, o := range []domain.Origin{{Resolved: source}, {Registry: source}, {Artifacts: []domain.Artifact{{URL: source}}}, {}} {
				in := ConfusionInput{Internal: patterns(t, ff.eco, "acme-*")}
				in.Packages = []domain.Package{pkg(t, ff.eco, "acme-a", "1.0.0", at(ff.file, o))}
				in.Registries = []domain.RegistryRef{{Ecosystem: ff.eco, Kind: kind, URL: index, Location: domain.Location{Path: ff.file, Line: 1}}}
				if got := verdictOf(t, in); got == "nothing" || got == "0 records" || got == "private" {
					t.Fatalf("%s %+v: %s", ff.file, o, got)
				}
				for _, fi := range confuse(t, in).Findings {
					facts := fi.Evidence[0].Facts
					for _, shown := range []string{facts["source"], facts["searched"]} {
						if strings.Contains(shown, "u:SECRETVALUE@") {
							t.Fatalf("secret in %q", shown)
						}
					}
				}
			}
		}
	})
}
