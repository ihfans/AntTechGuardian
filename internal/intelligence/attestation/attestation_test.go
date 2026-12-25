// SPDX-License-Identifier: AGPL-3.0-or-later

package attestation

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fulciocert"
)

type obj = map[string]any

const (
	repo   = "https://github.com/acme/demo"
	commit = "0123456789012345678901234567890123456789"
)

var (
	sum256 = strings.Repeat("ab", 32)
	sum512 = strings.Repeat("cd", 64)
)

func certificate(t testing.TB, repository string) string {
	t.Helper()
	return fulciocert.New(t, repository, commit)
}

func encode(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func inToto(t testing.TB, typ, name, algorithm, sum string, predicate any) string {
	return base64.StdEncoding.EncodeToString(encode(t, obj{
		"_type": "https://in-toto.io/Statement/v1", "predicateType": typ, "predicate": predicate,
		"subject": []obj{{"name": name, "digest": obj{algorithm: sum}}},
	}))
}

func pypiBundle(kind, repository, cert string, statements ...string) obj {
	var as []obj
	for _, s := range statements {
		as = append(as, obj{"version": 1, "verification_material": obj{"certificate": cert}, "envelope": obj{"statement": s, "signature": "AA=="}})
	}
	return obj{"publisher": obj{"kind": kind, "repository": repository, "workflow": "release.yml"}, "attestations": as}
}

func pypiDoc(t testing.TB, bundles ...obj) []byte {
	return encode(t, obj{"version": 1, "attestation_bundles": bundles})
}

func TestParsePyPI(t *testing.T) {
	const file = "demo_pkg-1.0-py3-none-any.whl"
	cert, other := certificate(t, repo), certificate(t, "https://github.com/evil/demo")
	good := inToto(t, pypiPublish, file, "sha256", sum256, nil)
	two := base64.StdEncoding.EncodeToString(encode(t, obj{
		"_type": "https://in-toto.io/Statement/v1", "predicateType": pypiPublish,
		"subject": []obj{{"name": file, "digest": obj{"sha256": sum256}}, {"name": "x", "digest": obj{"sha256": sum256}}},
	}))
	for _, tt := range []struct {
		name string
		body []byte
		want error
	}{
		{"good", pypiDoc(t, pypiBundle("GitHub", "acme/demo", cert, good)), nil},
		{"equivalent file name", pypiDoc(t, pypiBundle("GitHub", "Acme/demo", cert, inToto(t, pypiPublish, "Demo.Pkg-1.0-py3-none-any.whl", "sha256", sum256, nil))), nil},
		{"none", pypiDoc(t), ErrNone},
		{"only another type", pypiDoc(t, pypiBundle("GitHub", "acme/demo", cert, inToto(t, "https://example.invalid/x", file, "sha256", sum256, nil))), ErrNone},
		{"other hash", pypiDoc(t, pypiBundle("GitHub", "acme/demo", cert, inToto(t, pypiPublish, file, "sha256", strings.Repeat("00", 32), nil))), ErrOtherFile},
		{"no hash", pypiDoc(t, pypiBundle("GitHub", "acme/demo", cert, inToto(t, pypiPublish, file, "sha1", sum256, nil))), ErrOtherFile},
		{"other name", pypiDoc(t, pypiBundle("GitHub", "acme/demo", cert, inToto(t, pypiPublish, "demo_pkg-2.0.tar.gz", "sha256", sum256, nil))), ErrOtherFile},
		{"two subjects", pypiDoc(t, pypiBundle("GitHub", "acme/demo", cert, two)), ErrOtherFile},
		{"second does not fit", pypiDoc(t, pypiBundle("GitHub", "acme/demo", cert, good, inToto(t, slsaV1, file, "sha256", sum512, nil))), ErrOtherFile},
		{"publisher and certificate differ", pypiDoc(t, pypiBundle("GitHub", "acme/demo", other, good)), ErrRepository},
		{"bundles differ", pypiDoc(t, pypiBundle("GitHub", "acme/demo", cert, good), pypiBundle("GitHub", "evil/demo", other, good)), ErrRepository},
		{"publisher without repository", pypiDoc(t, pypiBundle("Google", "acme/demo", cert, good)), ErrInvalid},
		{"certificate without repository", pypiDoc(t, pypiBundle("GitHub", "acme/demo", certificate(t, ""), good)), ErrInvalid},
		{"terminal codes in the repository", pypiDoc(t, pypiBundle("GitHub", "a/\x1b[31m", certificate(t, "https://github.com/a/\x1b[31m"), good)), ErrInvalid},
		{"no certificate", pypiDoc(t, pypiBundle("GitHub", "acme/demo", "", good)), ErrInvalid},
		{"bad statement", pypiDoc(t, pypiBundle("GitHub", "acme/demo", cert, "e30=")), ErrInvalid},
		{"unknown version", []byte(`{"version": 2}`), ErrInvalid},
		{"not JSON", []byte(`<html>`), ErrInvalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := parsePyPI(tt.body, file, sum256)
			if !errors.Is(err, tt.want) || err != nil && c != (Claim{}) {
				t.Fatalf("got %+v, %v; want %v", c, err, tt.want)
			}
			if want := (Claim{Repository: repo, Workflow: "release.yml", Commit: commit}); err == nil && c != want {
				t.Errorf("claim = %+v", c)
			}
		})
	}
}

func npmDoc(t testing.TB, cert, name, sum, repository string, change func(obj)) []byte {
	predicate := obj{"buildDefinition": obj{"externalParameters": obj{"workflow": obj{"repository": repository, "path": ".github/workflows/release.yml"}}}}
	slsa := obj{"predicateType": slsaV1, "bundle": obj{
		"verificationMaterial": obj{"certificate": obj{"rawBytes": cert}},
		"dsseEnvelope":         obj{"payloadType": "application/vnd.in-toto+json", "payload": inToto(t, slsaV1, name, "sha512", sum, predicate)},
	}}
	if change != nil {
		change(slsa)
	}
	publish := obj{"predicateType": "https://github.com/npm/attestation/tree/main/specs/publish/v0.1", "bundle": obj{}}
	return encode(t, obj{"attestations": []obj{publish, slsa}})
}

func TestParseNPM(t *testing.T) {
	const subject = "pkg:npm/%40acme/demo@1.0.0"
	cert := certificate(t, repo)
	for _, tt := range []struct {
		name string
		body []byte
		want error
	}{
		{"good", npmDoc(t, cert, subject, sum512, repo, nil), nil},
		{"older bundle", npmDoc(t, cert, subject, sum512, repo, func(o obj) {
			o["bundle"].(obj)["verificationMaterial"] = obj{"x509CertificateChain": obj{"certificates": []obj{{"rawBytes": cert}}}}
		}), nil},
		{"older predicate", npmDoc(t, cert, subject, sum512, repo, func(o obj) {
			o["predicateType"] = slsaV02
			o["bundle"].(obj)["dsseEnvelope"].(obj)["payload"] = inToto(t, slsaV02, subject, "sha512", sum512, obj{"invocation": obj{
				"configSource": obj{"uri": "git+" + repo + "@refs/heads/main", "entryPoint": ".github/workflows/release.yml"},
			}})
		}), nil},
		{"only the statement of the registry", []byte(`{"attestations": [{"predicateType": "https://github.com/npm/attestation/tree/main/specs/publish/v0.1"}]}`), ErrNone},
		{"other hash", npmDoc(t, cert, subject, sum256, repo, nil), ErrOtherFile},
		{"other version", npmDoc(t, cert, "pkg:npm/%40acme/demo@1.0.1", sum512, repo, nil), ErrOtherFile},
		{"other repository", npmDoc(t, cert, subject, sum512, "https://github.com/evil/demo", nil), ErrRepository},
		{"no repository", npmDoc(t, cert, subject, sum512, "", nil), ErrInvalid},
		{"no certificate", npmDoc(t, "", subject, sum512, repo, nil), ErrInvalid},
		{"types differ", npmDoc(t, cert, subject, sum512, repo, func(o obj) { o["predicateType"] = slsaV02 }), ErrInvalid},
		{"other payload type", npmDoc(t, cert, subject, sum512, repo, func(o obj) {
			o["bundle"].(obj)["dsseEnvelope"].(obj)["payloadType"] = "text/plain"
		}), ErrInvalid},
		{"not JSON", nil, ErrInvalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := parseNPM(tt.body, "@acme/demo", "1.0.0", sum512)
			if !errors.Is(err, tt.want) || err != nil && c != (Claim{}) {
				t.Fatalf("got %+v, %v; want %v", c, err, tt.want)
			}
			if want := (Claim{Repository: repo, Workflow: ".github/workflows/release.yml", Commit: commit}); err == nil && c != want {
				t.Errorf("claim = %+v", c)
			}
		})
	}
}

func TestRequests(t *testing.T) {
	const file = "demo-1.0.tar.gz"
	var asked []string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.EscapedPath())
		w.WriteHeader(status)
		if strings.HasPrefix(r.URL.Path, "/integrity/") {
			_, _ = w.Write(pypiDoc(t, pypiBundle("GitHub", "acme/demo", certificate(t, repo), inToto(t, pypiPublish, file, "sha256", sum256, nil))))
			return
		}
		_, _ = w.Write(make([]byte, MaxSize+1))
	}))
	defer srv.Close()
	c := inet.New(inet.Options{UserAgent: "test"})

	if got, err := PyPI(t.Context(), c, srv.URL+"/", "demo", "1.0", file, sum256); err != nil || got.Repository != repo {
		t.Errorf("PyPI: %+v, %v", got, err)
	}
	if _, err := NPM(t.Context(), c, srv.URL, "@acme/demo", "1.0.0", sum512); !errors.Is(err, ErrInvalid) {
		t.Errorf("large answer: %v", err)
	}
	if want := "/integrity/demo/1.0/demo-1.0.tar.gz/provenance /-/npm/v1/attestations/@acme%2Fdemo@1.0.0"; strings.Join(asked, " ") != want {
		t.Errorf("asked for %q", asked)
	}
	status = http.StatusNotFound
	if _, err := PyPI(t.Context(), c, srv.URL, "demo", "1.0", file, sum256); !errors.Is(err, ErrNone) {
		t.Errorf("not found: %v", err)
	}
	status = http.StatusForbidden
	if _, err := PyPI(t.Context(), c, srv.URL, "demo", "1.0", file, sum256); err == nil || errors.Is(err, ErrNone) || errors.Is(err, ErrInvalid) {
		t.Errorf("refused: %v", err)
	}
	asked = nil
	for _, bad := range []string{"", "..", "a/b", "a?b", "a b", "%2e"} {
		if _, err := PyPI(t.Context(), c, srv.URL, bad, "1.0", file, sum256); !errors.Is(err, ErrInput) {
			t.Errorf("project %q: %v", bad, err)
		}
		if _, err := NPM(t.Context(), c, srv.URL, "demo", bad, sum512); !errors.Is(err, ErrInput) {
			t.Errorf("version %q: %v", bad, err)
		}
	}
	if len(asked) != 0 {
		t.Errorf("asked for %q", asked)
	}
}

func FuzzParse(f *testing.F) {
	cert := certificate(f, repo)
	f.Add(pypiDoc(f, pypiBundle("GitHub", "acme/demo", cert, inToto(f, pypiPublish, "demo-1.0.tar.gz", "sha256", sum256, nil))))
	f.Add(npmDoc(f, cert, "pkg:npm/demo@1.0.0", sum512, repo, nil))
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, parse := range []func() (Claim, error){
			func() (Claim, error) { return parsePyPI(body, "demo-1.0.tar.gz", sum256) },
			func() (Claim, error) { return parseNPM(body, "demo", "1.0.0", sum512) },
		} {
			c, err := parse()
			if (err == nil) != repositoryRe.MatchString(c.Repository) {
				t.Errorf("%+v, %v", c, err)
			}
		}
	})
}

// FuzzStatement changes the signed statement itself, which FuzzParse hardly
// reaches because it is encoded inside of the document.
func FuzzStatement(f *testing.F) {
	const file, subject = "demo-1.0.tar.gz", "pkg:npm/demo@1.0.0"
	cert := certificate(f, repo)
	decode := func(s string) []byte {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			f.Fatal(err)
		}
		return raw
	}
	f.Add(decode(inToto(f, pypiPublish, file, "sha256", sum256, nil)))
	f.Add(decode(inToto(f, slsaV1, subject, "sha512", sum512, obj{"buildDefinition": obj{"externalParameters": obj{
		"workflow": obj{"repository": repo, "path": "release.yml"},
	}}})))
	f.Add(decode(inToto(f, slsaV02, subject, "sha512", sum512, obj{"invocation": obj{
		"configSource": obj{"uri": "git+" + repo + "@refs/heads/main", "entryPoint": "release.yml"},
	}})))
	f.Fuzz(func(t *testing.T, raw []byte) {
		payload := base64.StdEncoding.EncodeToString(raw)
		c, err := parsePyPI(pypiDoc(t, pypiBundle("GitHub", "acme/demo", cert, payload)), file, sum256)
		checkClaim(t, raw, sum256, c, err)
		for _, typ := range []string{slsaV1, slsaV02} {
			c, err := parseNPM(npmDoc(t, cert, subject, sum512, repo, func(o obj) {
				o["predicateType"] = typ
				o["bundle"].(obj)["dsseEnvelope"].(obj)["payload"] = payload
			}), "demo", "1.0.0", sum512)
			checkClaim(t, raw, sum512, c, err)
		}
	})
}

// checkClaim: a claim is only made for a statement with the hash of the file,
// and only about the repository in the certificate.
func checkClaim(t *testing.T, statement []byte, sum string, c Claim, err error) {
	t.Helper()
	if err != nil {
		if c != (Claim{}) {
			t.Errorf("claim %+v with error %v", c, err)
		}
		return
	}
	// A JSON text may spell the hash with escapes, so compare the value.
	var s struct {
		Subject []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if json.Unmarshal(statement, &s) != nil || len(s.Subject) != 1 {
		t.Fatalf("claim %+v for a statement that is not about one file", c)
	}
	found := false
	for _, v := range s.Subject[0].Digest {
		found = found || strings.EqualFold(v, sum)
	}
	if !found || c.Repository != repo {
		t.Errorf("claim %+v for a statement about another file", c)
	}
}
