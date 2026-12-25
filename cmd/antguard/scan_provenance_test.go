// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fulciocert"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

const requestsWheel = "requests-2.31.0-py3-none-any.whl"

var requestsHash = strings.Repeat("ab", 32) // invented

// provenanceProject has two fresh patches of exploited vulnerabilities, one
// for npm and one for PyPI.
func provenanceProject(t *testing.T, extra string) string {
	files := npmLock("7.5.2")
	files["uv.lock"] = `version = 1
[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://files.pythonhosted.org/packages/aa/bb/` + requestsWheel + `", hash = "sha256:` + requestsHash + `" }]
`
	return temprepo.New(t, withFile(files, ".antguard.yaml", extra), temprepo.Options{})
}

func provenanceDB(t *testing.T) string {
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"), osvRecord(t, "GHSA-j8r2-6x86-q33q"))
	addTestKEV(t, db, testKEVEntry("CVE-2022-25883", domain.RansomwareUnknown), testKEVEntry("CVE-2023-32681", domain.RansomwareUnknown))
	fresh := textNow.Add(-24 * time.Hour)
	addTestReleases(t, db, domain.EcosystemNPM, textNow, textNow, storage.Release{Name: "semver", Version: "7.5.2", Published: fresh})
	addTestReleases(t, db, domain.EcosystemPyPI, textNow, textNow, storage.Release{Name: "requests", Version: "2.31.0", Published: fresh})
	return db
}

// fakeAttestations serves both registries with attestations that fit in every
// way that can be checked without the signature, and returns the paths it was
// asked for since the last call.
func fakeAttestations(t *testing.T) func() []string {
	t.Helper()
	encode := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	type m = map[string]any
	statement := func(predicateType, name, algorithm, sum string, predicate any) string {
		return base64.StdEncoding.EncodeToString([]byte(encode(m{
			"_type": "https://in-toto.io/Statement/v1", "predicateType": predicateType, "predicate": predicate,
			"subject": []m{{"name": name, "digest": m{algorithm: sum}}},
		})))
	}
	commit := strings.Repeat("0123", 10)
	const slsa = "https://slsa.dev/provenance/v1"
	answers := map[string]string{
		"/-/npm/v1/attestations/semver@7.5.2": encode(m{"attestations": []m{{"predicateType": slsa, "bundle": m{
			"verificationMaterial": m{"certificate": m{"rawBytes": fulciocert.New(t, "https://github.com/npm/node-semver", commit)}},
			"dsseEnvelope": m{"payloadType": "application/vnd.in-toto+json", "payload": statement(slsa, "pkg:npm/semver@7.5.2", "sha512", strings.Repeat("0", 128),
				m{"buildDefinition": m{"externalParameters": m{"workflow": m{"repository": "https://github.com/npm/node-semver", "path": ".github/workflows/release.yml"}}}})},
		}}}}),
		"/integrity/requests/2.31.0/" + requestsWheel + "/provenance": encode(m{"version": 1, "attestation_bundles": []m{{
			"publisher": m{"kind": "GitHub", "repository": "psf/requests", "workflow": "publish.yml"},
			"attestations": []m{{
				"verification_material": m{"certificate": fulciocert.New(t, "https://github.com/psf/requests", commit)},
				"envelope":              m{"statement": statement("https://docs.pypi.org/attestations/publish/v1", requestsWheel, "sha256", requestsHash, nil)},
			}},
		}}}),
	}
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.URL.Path)
		if body, ok := answers[r.URL.Path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		http.NotFound(w, r)
	}))
	oldNPM, oldPyPI, oldBackoff := npmRegistryURL, pypiRegistryURL, osvRetryBackoff
	npmRegistryURL, pypiRegistryURL, osvRetryBackoff = srv.URL, srv.URL, time.Millisecond
	t.Cleanup(func() {
		npmRegistryURL, pypiRegistryURL, osvRetryBackoff = oldNPM, oldPyPI, oldBackoff
		srv.Close()
	})
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := paths
		paths = nil
		slices.Sort(out)
		return out
	}
}

// exemptions returns the exemption of each cooldown finding by package.
func exemptions(t *testing.T, rep scanReport) map[string]scanCooldownExemption {
	t.Helper()
	out := map[string]scanCooldownExemption{}
	for _, f := range rep.findingsOf(checkCooldown) {
		if f.Release.Exemption == nil || f.Release.Status != releaseViolation || f.Release.Exemption.Granted {
			t.Fatalf("%s: %+v", f.Package.Name, f.Release)
		}
		out[f.Package.Name] = *f.Release.Exemption
	}
	return out
}

// TestScanProvenanceClaimed: an attestation that a registry shows is
// reported, and never enough for the emergency exemption.
func TestScanProvenanceClaimed(t *testing.T) {
	setClock(t, textNow)
	asked := fakeAttestations(t)
	db, dir := provenanceDB(t), provenanceProject(t, "")

	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	for name, x := range exemptions(t, rep) {
		if x.Provenance != "unknown" || x.ProvenanceReason != "lookup_off" || x.ProvenanceClaim != nil {
			t.Errorf("off: %s: %+v", name, x)
		}
	}
	if p := asked(); len(p) != 0 || rep.Cooldown.ProvenanceLookups != nil {
		t.Errorf("off by default: asked for %v", p)
	}

	r = scanIn(t, dir, "scan", "--db-path", db, "--output", "json", "--registry-lookup")
	rep = decodeScan(t, r)
	got := exemptions(t, rep)
	if r.code != domain.ExitPolicyFail || len(got) != 2 {
		t.Fatalf("exit %d, %+v", r.code, got)
	}
	for name, repository := range map[string]string{"semver": "https://github.com/npm/node-semver", "requests": "https://github.com/psf/requests"} {
		x := got[name]
		if x.Provenance != "claimed" || !slices.Equal(x.Blockers, []string{"provenance_claimed"}) || x.ProvenanceClaim == nil ||
			x.ProvenanceClaim.Repository != repository || x.ProvenanceClaim.Files != 1 {
			t.Errorf("%s: %+v %+v", name, x, x.ProvenanceClaim)
		}
	}
	if want := []scanProvenanceLookup{{Registry: "registry.npmjs.org", Sent: 1}, {Registry: "pypi.org", Sent: 1}}; !slices.Equal(rep.Cooldown.ProvenanceLookups, want) {
		t.Errorf("lookups = %+v", rep.Cooldown.ProvenanceLookups)
	}
	if want := []string{"/-/npm/v1/attestations/semver@7.5.2", "/integrity/requests/2.31.0/" + requestsWheel + "/provenance"}; !slices.Equal(asked(), want) {
		t.Errorf("asked for other paths than %v", want)
	}
	for _, lang := range []string{"en", "id"} {
		golden.AssertString(t, "scan_provenance."+lang+".txt", scanIn(t, dir, "--lang", lang, "scan", "--db-path", db, "--registry-lookup").stdout)
	}
}

// TestScanProvenancePrivate: a private name is not sent for its provenance
// either, whatever the lockfile says.
func TestScanProvenancePrivate(t *testing.T) {
	setClock(t, textNow)
	asked := fakeAttestations(t)
	dir := provenanceProject(t, "internal_packages: {npm: [semver], pypi: [requests]}\n")
	rep := decodeScan(t, scanIn(t, dir, "scan", "--db-path", provenanceDB(t), "--output", "json", "--registry-lookup"))
	for name, x := range exemptions(t, rep) {
		if x.Provenance != "unknown" || x.ProvenanceReason != "internal_package" {
			t.Errorf("%s: %+v", name, x)
		}
	}
	if p := asked(); len(p) != 0 {
		t.Errorf("the registries were asked for %v", p)
	}
	if want := []scanProvenanceLookup{{Registry: "registry.npmjs.org", Withheld: 1}, {Registry: "pypi.org", Withheld: 1}}; !slices.Equal(rep.Cooldown.ProvenanceLookups, want) {
		t.Errorf("lookups = %+v", rep.Cooldown.ProvenanceLookups)
	}
}

// TestProvenanceReasonTexts: every reason why a source does not know or does
// not accept the provenance has a message.
func TestProvenanceReasonTexts(t *testing.T) {
	for _, r := range []cooldown.ProvenanceReason{
		cooldown.ProvenanceNotAsked, cooldown.ProvenanceNotSupported, cooldown.ProvenanceNoHash, cooldown.ProvenanceFailed,
		cooldown.ProvenanceLimit, cooldown.ProvenanceNone, cooldown.ProvenanceOtherFile, cooldown.ProvenanceOtherRepository, cooldown.ProvenanceInvalid,
		cooldown.ProvenanceReason(cooldown.InternalPackage), cooldown.ProvenanceReason(cooldown.OtherRegistry), cooldown.ProvenanceReason(cooldown.RegistryNotRecorded),
	} {
		if provenanceReasonKeys[r] == "" {
			t.Errorf("reason %q has no message", r)
		}
	}
	for _, lang := range []string{"en", "id"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "locales", lang, "lookup.toml"))
		if err != nil {
			t.Fatal(err)
		}
		for r, key := range provenanceReasonKeys {
			if !strings.Contains(string(data), "\n"+key+" = ") {
				t.Errorf("%s: %s: message %s is missing", lang, r, key)
			}
		}
	}
}
