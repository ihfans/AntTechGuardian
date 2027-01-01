// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

func configuredFor(t *testing.T, eco domain.Ecosystem, url string) map[domain.Ecosystem][]registryurl.URL {
	t.Helper()
	u, err := registryurl.ParseRegistry(url)
	if err != nil {
		t.Fatal(err)
	}
	return map[domain.Ecosystem][]registryurl.URL{eco: {u}}
}

func configRef(url string) domain.RegistryRef {
	return domain.RegistryRef{Ecosystem: domain.EcosystemNPM, Kind: domain.RegistryConfig, URL: url, Location: domain.Location{Path: ".npmrc", Line: 3}}
}

// TestRegistryOfConfigurationFile: whatever is in such a URL, only its scheme
// and host are shown, and no part of a URL that is unclear.
func TestRegistryOfConfigurationFile(t *testing.T) {
	for url, want := range map[string][]string{
		"https://registry.npmjs.org/":                nil,
		"https://registry.yarnpkg.com":               nil,
		"https://npm.example.invalid/hunter2/npm/":   {"005 medium registry_not_configured"},
		"https://bot:hunter2@npm.example.invalid/":   {"005 medium registry_not_configured"},
		"http://npm.example.invalid/?token=hunter2":  {"003 high unencrypted_transport", "005 medium registry_not_configured"},
		"http://registry.npmjs.org/":                 {"003 high unencrypted_transport"},
		"https://bot:hunter2/x@npm.example.invalid/": {"005 high"},
		"https://hunter2":                            {"005 medium registry_not_configured"},
		"https://${TOKEN}@npm.example.invalid/":      {"gap host environment_variable"},
		"https://npm.example.invalid/${X}/":          {"005 medium registry_not_configured"},
		"http://npm.example.invalid/${X}":            {"003 high unencrypted_transport", "005 medium registry_not_configured"},
		"https://registry.npmjs.org/${X}":            {"gap host environment_variable"},
		"https://npm.example.invalid${X}/":           {"gap host environment_variable"},
		"https://bot:hunter2/${X}@npm.example/":      {"gap host environment_variable"},
		`https://bot:hunter2\@npm.example.invalid/`:  {"005 high"},
		"hunter2": {"005 high"},
		"":        {"gap host source_unreadable"},
	} {
		res := check(t, Input{Registries: []domain.RegistryRef{configRef(url)}})
		got := outcome(res)
		for i := range got {
			if strings.HasPrefix(got[i], "005 high ") {
				got[i] = "005 high"
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", url, outcome(res), want)
		}
		if url != "https://hunter2" && strings.Contains(fmt.Sprintf("%+v", res), "hunter2") {
			t.Errorf("%s: the result shows a secret: %+v", url, res)
		}
	}
}

func TestRegistryOfConfigurationFileAllowed(t *testing.T) {
	in := Input{Allowed: configuredFor(t, domain.EcosystemNPM, "https://npm.example.invalid/repo"), Registries: []domain.RegistryRef{
		configRef("https://npm.example.invalid/repo/"),
	}}
	if got := outcome(check(t, in)); got != nil {
		t.Errorf("configured registry: %q", got)
	}
	in.Registries = []domain.RegistryRef{configRef("https://registry.npmjs.org/")}
	if got := outcome(check(t, in)); !slices.Equal(got, []string{"005 high registry_not_configured"}) {
		t.Errorf("public registry instead of the configured one: %q", got)
	}
	// A line that names a registry for several scopes is one piece of evidence.
	one, two := configRef("https://npm.example.invalid/"), configRef("https://npm.example.invalid/")
	one.Scope, two.Scope = "@a", "@b"
	if res := check(t, Input{Registries: []domain.RegistryRef{one, two}}); len(res.Findings) != 1 || len(res.Findings[0].Evidence) != 1 {
		t.Errorf("two scopes: %+v", res.Findings)
	}
	// The file adds no trust: a package from its registry is still foreign.
	in = Input{Registries: []domain.RegistryRef{configRef("https://npm.example.invalid/")}, Packages: []domain.Package{pkg(t, domain.EcosystemNPM, "a", "1.0.0",
		at("package-lock.json", domain.Origin{Resolved: "https://npm.example.invalid/a/-/a-1.0.0.tgz", Integrity: sri}))}}
	if got := outcome(check(t, in)); !slices.Equal(got, []string{"001 high host_not_a_registry", "005 medium registry_not_configured"}) {
		t.Errorf("package from the registry of .npmrc: %q", got)
	}
}
