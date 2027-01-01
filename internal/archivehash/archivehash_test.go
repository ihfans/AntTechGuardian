// SPDX-License-Identifier: AGPL-3.0-or-later

package archivehash

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func sri(algorithm, value string) string {
	raw, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return algorithm + "-" + base64.StdEncoding.EncodeToString(raw)
}

var (
	a40, a64, b64, a128 = strings.Repeat("a", 40), strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("a", 128)
	sha1a               = Digest{"sha1", a40}
	sha256a, sha256b    = Digest{"sha256", a64}, Digest{"sha256", b64}
	sha512a             = Digest{"sha512", a128}
)

func TestOfOrigin(t *testing.T) {
	for name, tc := range map[string]struct {
		origin domain.Origin
		want   []Digest
	}{
		"SRI":                      {domain.Origin{Integrity: sri("sha512", a128)}, []Digest{sha512a}},
		"SRI without padding":      {domain.Origin{Integrity: strings.TrimRight(sri("sha512", a128), "=")}, []Digest{sha512a}},
		"several":                  {domain.Origin{Integrity: sri("sha1", a40) + " " + sri("sha512", a128) + "?x"}, []Digest{sha1a, sha512a}},
		"hexadecimal":              {domain.Origin{Integrity: "SHA256:" + strings.ToUpper(a64)}, []Digest{sha256a}},
		"Yarn 2 checksum":          {domain.Origin{Integrity: "10c0/" + a128}, nil},
		"Go":                       {domain.Origin{Integrity: "h1:" + base64.StdEncoding.EncodeToString(make([]byte, 32))}, nil},
		"length of another":        {domain.Origin{Integrity: "sha512:" + a64}, nil},
		"unknown algorithm":        {domain.Origin{Integrity: "sha3:" + a64}, nil},
		"Yarn 1 without integrity": {domain.Origin{Resolved: "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#" + a40}, []Digest{sha1a}},
		"Python URL":               {domain.Origin{Resolved: "https://example.invalid/a.whl#egg=a&sha256=" + a64}, []Digest{sha256a}},
		"git commit":               {domain.Origin{Resolved: "git+https://example.invalid/a.git#" + a40}, nil},
		"commit of a checkout":     {domain.Origin{Resolved: "https://example.invalid/a.git#" + a40, VCS: true}, nil},
		"files": {domain.Origin{Integrity: "sha256:" + a64, Artifacts: []domain.Artifact{
			{Integrity: "sha256:" + a64}, {Integrity: "sha256:" + b64}, {URL: "https://example.invalid/b.whl#sha256=" + b64},
		}}, []Digest{sha256a, sha256b}},
	} {
		if got := OfOrigin(&tc.origin); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	r := domain.Requirement{Kind: domain.RequirementURL, Source: "https://example.invalid/a.whl#sha256=" + a64, Hashes: []string{"sha256:" + b64}}
	o := r.Origin()
	if got := OfOrigin(&o); !slices.Equal(got, []Digest{sha256b, sha256a}) {
		t.Errorf("requirement: %v", got)
	}
}

func TestRecorded(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "engine", "compromise", "testdata", "osv", "MAL-2026-22022.json"))
	if err != nil {
		t.Fatal(err)
	}
	files, complete := Recorded(raw)
	f := File{domain.EcosystemNPM, "create-shopnex-app", "create-shopnex-app-3.56.5.tgz"}
	if ds := files[f]; !complete || len(files) != 1 || len(ds) != 2 || ds[0].Algorithm != "sha512" || ds[1].Hex != "b0567fab735092152d58e9b437bfc7b433ac2b49" {
		t.Errorf("real record: %v, %t", files, complete)
	}

	record := func(integrity string) string {
		return `{"affected":[{"package":{"ecosystem":"npm","name":"a"},"database_specific":{"indicators":{"package_integrity":` + integrity + `}}}]}`
	}
	good := `{"filename":"a.tgz","hashes":{"sha256":"` + a64 + `"}}`
	for name, tc := range map[string]struct {
		raw      string
		digests  []Digest
		complete bool
	}{
		"none":                      {`{"affected":[]}`, nil, true},
		"empty":                     {record(`[]`), nil, true},
		"good":                      {record(`[` + good + `]`), []Digest{sha256a}, true},
		"SHA-256 as sha512_sri":     {record(`[{"filename":"a.tgz","hashes":{"sha512_sri":"` + sri("sha256", a64) + `"}}]`), []Digest{sha256a}, true},
		"with other kinds":          {record(`[{"filename":"a.tgz","hashes":{"blake2b_256":"x","sha256":"` + a64 + `"}}]`), []Digest{sha256a}, true},
		"one of two cannot be read": {record(`[{"filename":"a.tgz","hashes":{"sha256":"x"}},` + good + `]`), []Digest{sha256a}, false},
		"hash of an empty file":     {record(`[{"filename":"a.tgz","hashes":{"md5":"d41d8cd98f00b204e9800998ecf8427e"}}]`), nil, false},
		"other layout":              {record(`{"a":1}`), nil, false},
		"entry of another type":     {record(`["x",` + good + `]`), []Digest{sha256a}, false},
		"not JSON":                  {`{"package_integrity"`, nil, false},
	} {
		files, complete := Recorded([]byte(tc.raw))
		if got := files[File{domain.EcosystemNPM, "a", "a.tgz"}]; !slices.Equal(got, tc.digests) || complete != tc.complete {
			t.Errorf("%s: %v, %t", name, files, complete)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("sha512-AAAA sha1-x?y sha256:00,md5:d41d8cd98f00b204e9800998ecf8427e")
	f.Fuzz(func(t *testing.T, v string) {
		for _, d := range slices.Concat(Parse(v), fragment(v)) {
			if n, ok := New(d.Algorithm, d.Hex); !ok || n != d || !slices.Contains(Algorithms, d.Algorithm) {
				t.Errorf("%q gives %v", v, d)
			}
		}
	})
}

func FuzzRecorded(f *testing.F) {
	f.Add([]byte(`{"affected":[{"package":{"ecosystem":"npm","name":"a"},"database_specific":{"indicators":{"package_integrity":[{"filename":"f","hashes":{"sha1":"x"}}]}}}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		files, _ := Recorded(raw)
		for file, ds := range files {
			if len(ds) == 0 || file.Package == "" {
				t.Errorf("%q gives %v: %v", raw, file, ds)
			}
		}
	})
}
