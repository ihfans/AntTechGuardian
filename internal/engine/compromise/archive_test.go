// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func pkgOf(t *testing.T, purl, name string, origins ...domain.Origin) *domain.Package {
	t.Helper()
	p, err := domain.NewPackage(purl, name, domain.ScopeProd, domain.RelationshipDirect)
	if err != nil {
		t.Fatal(err)
	}
	p.Origins = origins
	return p
}

// TestCompareArchives uses the layouts found in real records: "sha1" and
// "sha512_sri" for npm, "sha256" and others for PyPI.
func TestCompareArchives(t *testing.T) {
	const (
		file = "package-lock.json"
		sha1 = "b0567fab735092152d58e9b437bfc7b433ac2b49"
		sri  = "sha512-diATWF7pM3++R7xyv+aGssZYQRu8bDb04gSDVMjlUe+9IwShZt3pEsyc5xiI+Gk7Yt8TStz3lG9+3DMCJ3A7rQ=="
	)
	npm := collect([]Record{record(t, "MAL-2026-22022")}, nil).archives
	if len(npm) != 1 || npm[0].file != "create-shopnex-app-3.56.5.tgz" {
		t.Fatalf("archives of the record: %+v", npm)
	}
	raw, _ := hex.DecodeString(sha1)
	sha1SRI := "sha1-" + base64.StdEncoding.EncodeToString(raw)
	other := "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))
	otherSHA1 := "sha1-" + base64.StdEncoding.EncodeToString(make([]byte, 20))
	wheel, sdist, foreign := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	pypi := []archiveHashes{
		{"MAL-1", "bad_pkg-1.0-py3-none-any.whl", map[string]string{"sha256": wheel, "md5": "x"}},
		{"MAL-1", "bad-pkg-1.0.0.tar.gz", map[string]string{"sha256": strings.ToUpper(sdist)}},
	}
	in := func(v string) domain.Origin {
		return domain.Origin{Location: domain.Location{Path: file}, Integrity: v}
	}
	files := func(vs ...string) domain.Origin {
		o := in("")
		for _, v := range vs {
			o.Artifacts = append(o.Artifacts, domain.Artifact{Integrity: v})
		}
		return o
	}
	npmPkg := func(v string, o ...domain.Origin) *domain.Package {
		return pkgOf(t, "pkg:npm/create-shopnex-app@"+v, "create-shopnex-app", o...)
	}
	pyPkg := func(v string, o ...domain.Origin) *domain.Package {
		return pkgOf(t, "pkg:pypi/bad-pkg@"+v, "Bad.Pkg", o...)
	}
	elsewhere := in(sri)
	elsewhere.Location.Path = "other/package-lock.json"
	for name, tc := range map[string]struct {
		pkg       *domain.Package
		archives  []archiveHashes
		status    string
		algorithm string
	}{
		"same":                        {npmPkg("3.56.5", in(sri)), npm, ArchiveSame, "sha512"},
		"same SHA-1":                  {npmPkg("3.56.5", in(sha1SRI)), npm, ArchiveSame, "sha1"},
		"one of two":                  {npmPkg("3.56.5", in(otherSHA1+" "+sri+"?x")), npm, ArchiveSame, "sha512"},
		"same file, other version":    {npmPkg("1.0.0", in(sri)), npm, ArchiveSame, "sha512"},
		"different":                   {npmPkg("3.56.5", in(other)), npm, ArchiveDifferent, "sha512"},
		"different SHA-1":             {npmPkg("3.56.5", in(otherSHA1)), npm, ArchiveDifferent, "sha1"},
		"another version":             {npmPkg("1.0.0", in(other)), npm, ArchiveNotRecorded, ""},
		"no hash in the advisory":     {npmPkg("3.56.5", in(sri)), nil, ArchiveNotRecorded, ""},
		"no hash in the lockfile":     {npmPkg("3.56.5", in("")), npm, ArchiveNoHash, ""},
		"hash in another lockfile":    {npmPkg("3.56.5", in(""), elsewhere), npm, ArchiveNoHash, ""},
		"checksum of a zip archive":   {npmPkg("3.56.5", in("10c0/"+strings.Repeat("d", 128))), npm, ArchiveNotComparable, ""},
		"unusable hash":               {npmPkg("3.56.5", in("sha512-!")), npm, ArchiveNotComparable, ""},
		"other algorithm":             {npmPkg("3.56.5", in("sha256:"+foreign)), npm, ArchiveNotComparable, ""},
		"wheel":                       {pyPkg("1.0", files("sha256:"+foreign, "sha256:"+wheel)), pypi, ArchiveSame, "sha256"},
		"sdist":                       {pyPkg("1.0", files("sha256:"+sdist)), pypi, ArchiveSame, "sha256"},
		"list of a requirements file": {pyPkg("1.0", in("sha256:"+foreign+" sha256:"+sdist)), pypi, ArchiveSame, "sha256"},
		"other Python file":           {pyPkg("1.0.0", files("sha256:"+foreign)), pypi, ArchiveDifferent, "sha256"},
		"other Python version":        {pyPkg("1.1", files("sha256:"+foreign)), pypi, ArchiveNotRecorded, ""},
	} {
		got := compareArchives(tc.pkg, file, tc.archives)
		if got.Status != tc.status || got.Algorithm != tc.algorithm || got.Lockfile != file || (got.File != "") != (tc.algorithm != "") || (got.Advisory != "") != (tc.algorithm != "") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func FuzzIntegrityDigests(f *testing.F) {
	f.Add("sha512-AAAA sha1-x?y sha256:00,md5:d41d8cd98f00b204e9800998ecf8427e")
	f.Fuzz(func(t *testing.T, v string) {
		for _, d := range integrityDigests(v) {
			a, x, _ := strings.Cut(d, ":")
			if len(x) != digestLength[a] || !slices.Contains([]string{"md5", "sha1", "sha256", "sha512"}, a) {
				t.Errorf("%q gives %q", v, d)
			}
		}
	})
}
