// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestPackageVersionHasNoSecrets(t *testing.T) {
	const secret = "S3CRET"
	for in, want := range map[string]string{
		"1.2.3":     "1.2.3",
		"^1.0.0":    "^1.0.0",
		"user/repo": "user/repo",
		"https://bob:S3CRET@example.com/y-1.0.0.tgz?token=S3CRET": "https://example.com/y-1.0.0.tgz",
		"https://S3CRET@example.com/y.tgz":                        "https://example.com/y.tgz",
		"https://bob:S3CRET@S3CRET@example.com":                   "https://example.com",
		"git+https://x:S3CRET@github.com/a/b.git?S3CRET#main":     "git+https://github.com/a/b.git#main",
		"git+ssh://git@github.com/a/b.git#0123":                   "git+ssh://git@github.com/a/b.git#0123",
		"git+ssh://git:S3CRET@github.com/a/b.git":                 "git+ssh://github.com/a/b.git",
		"https://example.com/@scope/x.tgz":                        "https://example.com/@scope/x.tgz",
	} {
		p, err := newPackage("x", in, domain.ScopeProd, domain.Location{Path: "package.json"})
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if p.Version != want || strings.Contains(p.PURL.ToString(), secret) {
			t.Errorf("%s: version %q, purl %s; want %q", in, p.Version, p.PURL.ToString(), want)
		}
	}
}
