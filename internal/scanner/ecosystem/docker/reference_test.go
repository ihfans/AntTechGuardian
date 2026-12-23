// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"strings"
	"testing"
)

var (
	hex64  = strings.Repeat("a", 64)
	sha256 = "sha256:" + hex64
)

func TestParseReference(t *testing.T) {
	tests := []struct {
		in       string
		name     string
		tag      string
		digest   string
		purl     string
		full     string
		floating bool
	}{
		{in: "nginx", name: "docker.io/library/nginx", purl: "pkg:docker/nginx@latest", full: "docker.io/library/nginx", floating: true},
		{in: "nginx:latest", name: "docker.io/library/nginx", tag: "latest", purl: "pkg:docker/nginx@latest", full: "docker.io/library/nginx:latest", floating: true},
		{in: "nginx:1.27-alpine", name: "docker.io/library/nginx", tag: "1.27-alpine", purl: "pkg:docker/nginx@1.27-alpine", full: "docker.io/library/nginx:1.27-alpine"},
		{in: "library/nginx:1", name: "docker.io/library/nginx", tag: "1", purl: "pkg:docker/nginx@1", full: "docker.io/library/nginx:1"},
		{in: "docker.io/library/nginx:1", name: "docker.io/library/nginx", tag: "1", purl: "pkg:docker/nginx@1", full: "docker.io/library/nginx:1"},
		{in: "index.docker.io/nginx:1", name: "docker.io/library/nginx", tag: "1", purl: "pkg:docker/nginx@1", full: "docker.io/library/nginx:1"},
		{in: "bitnami/redis:7.2", name: "docker.io/bitnami/redis", tag: "7.2", purl: "pkg:docker/bitnami/redis@7.2", full: "docker.io/bitnami/redis:7.2"},
		{in: "ghcr.io/owner/app:v1", name: "ghcr.io/owner/app", tag: "v1", purl: "pkg:docker/owner/app@v1?repository_url=ghcr.io", full: "ghcr.io/owner/app:v1"},
		{in: "gcr.io/distroless/static-debian12", name: "gcr.io/distroless/static-debian12", purl: "pkg:docker/distroless/static-debian12@latest?repository_url=gcr.io", full: "gcr.io/distroless/static-debian12", floating: true},
		{in: "localhost:5000/app", name: "localhost:5000/app", purl: "pkg:docker/app@latest?repository_url=localhost:5000", full: "localhost:5000/app", floating: true},
		{in: "localhost/app:1", name: "localhost/app", tag: "1", purl: "pkg:docker/app@1?repository_url=localhost", full: "localhost/app:1"},
		{in: "Registry.Example.COM:443/a/b/c:1", name: "Registry.Example.COM:443/a/b/c", tag: "1", purl: "pkg:docker/a/b/c@1?repository_url=Registry.Example.COM:443", full: "Registry.Example.COM:443/a/b/c:1"},
		{in: "Host/app", name: "Host/app", purl: "pkg:docker/app@latest?repository_url=Host", full: "Host/app", floating: true},
		{in: "nginx@" + sha256, name: "docker.io/library/nginx", digest: sha256, purl: "pkg:docker/nginx@" + sha256, full: "docker.io/library/nginx@" + sha256},
		{in: "nginx:1.27@" + sha256, name: "docker.io/library/nginx", tag: "1.27", digest: sha256, purl: "pkg:docker/nginx@" + sha256, full: "docker.io/library/nginx:1.27@" + sha256},
		{in: "nginx:latest@" + sha256, name: "docker.io/library/nginx", tag: "latest", digest: sha256, purl: "pkg:docker/nginx@" + sha256, full: "docker.io/library/nginx:latest@" + sha256},
		{in: "a/b__c-d.e:x", name: "docker.io/a/b__c-d.e", tag: "x", purl: "pkg:docker/a/b__c-d.e@x", full: "docker.io/a/b__c-d.e:x"},
		{in: "[::1]:5000/app:1", name: "[::1]:5000/app", tag: "1", purl: "pkg:docker/app@1?repository_url=%5B::1%5D:5000", full: "[::1]:5000/app:1"},
		{in: "localhost:5000", name: "docker.io/library/localhost", tag: "5000", purl: "pkg:docker/localhost@5000", full: "docker.io/library/localhost:5000"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			r, err := parseReference(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			purl := r.PURL()
			if r.Name() != tt.name || r.Tag != tt.tag || r.Digest != tt.digest || purl.ToString() != tt.purl ||
				r.String() != tt.full || r.Floating() != tt.floating || r.Pinned() != (tt.digest != "") {
				t.Errorf("got name=%q tag=%q digest=%q purl=%q full=%q floating=%v", r.Name(), r.Tag, r.Digest, purl.ToString(), r.String(), r.Floating())
			}
		})
	}
}

func TestParseReferenceInvalid(t *testing.T) {
	for _, in := range []string{
		"", ":1", "@" + sha256, "Nginx", "nginx:", "nginx:-x", "nginx@sha256:abc", "nginx@md5:" + hex64,
		"nginx@sha256:" + strings.Repeat("A", 64), "nginx@" + hex64, "nginx:1@", "a//b", "a/", "/a", "-a", "a-",
		"a..b", "a___b", "ex ample", "nginx:" + strings.Repeat("t", 129), hex64, strings.Repeat("a", 256),
		"bad_host.com/app", "Foo/Bar", "nginx:1:2", "ghcr.io/Owner/app", "-x.io/app", "nginx\n",
	} {
		if r, err := parseReference(in); err == nil {
			t.Errorf("parseReference(%q) = %+v, want error", in, r)
		}
	}
}
