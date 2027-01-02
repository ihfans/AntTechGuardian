// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// fixtureSeeds adds the corpus files whose names match keep as seeds.
func fixtureSeeds(f *testing.F, keep func(string) bool) {
	f.Helper()
	root := filepath.Join("..", "..", "..", "..", "testdata", "fixtures", "docker")
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !keep(d.Name()) {
			return nil //nolint:nilerr // missing seeds are not an error
		}
		if data, err := os.ReadFile(p); err == nil { //nolint:gosec // test seed from the repository
			f.Add(data)
		}
		return nil
	})
}

// checkResult verifies the invariants of a successful parse.
func checkResult(t *testing.T, res *domain.ParseResult) {
	t.Helper()
	for _, k := range res.Graph.Keys() {
		p, _ := res.Graph.Package(k)
		if err := p.Validate(); err != nil {
			t.Fatalf("invalid package %s: %v", k, err)
		}
		if p.Ecosystem != domain.EcosystemContainerImage || p.Relationship != domain.RelationshipDirect {
			t.Fatalf("package %s: ecosystem %q relationship %q", k, p.Ecosystem, p.Relationship)
		}
		if strings.Contains(p.Name+p.Version+p.Resolved, unknownMark) {
			t.Fatalf("package %s carries an unknown part", k)
		}
		if p.Integrity != "" && p.Integrity != p.Version {
			t.Fatalf("package %s: integrity %q differs from digest version %q", k, p.Integrity, p.Version)
		}
	}
	for _, r := range res.Requirements {
		if err := r.Validate(); err != nil {
			t.Fatalf("invalid requirement %+v: %v", r, err)
		}
		if r.Resolved() {
			t.Fatalf("requirement %+v resolved", r)
		}
	}
}

func fuzzParse(t *testing.T, name string, data []byte) {
	fsys := fstest.MapFS{name: {Data: data}}
	res, err := Adapter{}.Parse(context.Background(), fsys, name)
	if err != nil {
		return
	}
	checkResult(t, res)
}

func FuzzDockerfile(f *testing.F) {
	for _, s := range []string{
		"FROM alpine:3\n",
		"# syntax=docker/dockerfile:1\nARG V=1\nFROM node:${V:-2} AS a\nRUN --mount=from=busybox,target=/b <<EOF\nFROM x\nEOF\nFROM a\nCOPY --from=0 / /\n",
		"# escape=`\nFROM `\n  alpine\n",
		"ARG R\nFROM ${R}/x:1\nFROM scratch\nCOPY --from=gcr.io/a/b@sha256:" + hex64 + " / /\n",
		"FROM a AS b\nARG F=x\nCOPY [\"$F\", \"/r/\"]\nFROM b\nCOPY --from=b /r /q\nRUN --mount=type=bind,source=.,target=/m <<E\npip install -r /q/x -r /m/y\nE\n",
		"FROM a AS b\nONBUILD COPY r /r\nONBUILD RUN <<E\npip-sync /r\nE\nFROM b\nRUN uv pip sync -c /r /r\nONBUILD RUN pip install -r /r\n",
	} {
		f.Add([]byte(s))
	}
	fixtureSeeds(f, func(n string) bool { return !isCompose(n) && (Adapter{}).Handles(n) })
	f.Fuzz(func(t *testing.T, data []byte) { fuzzParse(t, "Dockerfile", data) })
}

func FuzzCompose(f *testing.F) {
	for _, s := range []string{
		"services:\n  a:\n    image: nginx:${T:-1}\n",
		"x: &x\n  image: a\nservices:\n  b:\n    <<: *x\n  c: *x\n  d:\n    build: .\n    image: e\n",
		"services:\n  a:\n    image: !reset null\n",
	} {
		f.Add([]byte(s))
	}
	fixtureSeeds(f, isCompose)
	f.Fuzz(func(t *testing.T, data []byte) { fuzzParse(t, "compose.yaml", data) })
}

func FuzzReference(f *testing.F) {
	for _, s := range []string{"nginx", "a/b:c", "ghcr.io/o/a:1@sha256:" + hex64, "localhost:5000/x", "[::1]/a"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := parseReference(s)
		if err != nil {
			return
		}
		// The normalized form must parse to the same reference.
		again, err := parseReference(r.String())
		if err != nil || again != r {
			t.Fatalf("%q normalized to %q, which parses to %+v, %v", s, r.String(), again, err)
		}
		purl := r.PURL()
		str := purl.ToString()
		parsed, err := domain.ParsePURL(str)
		if err != nil {
			t.Fatalf("%q: PURL %s does not parse: %v", s, str, err)
		}
		if parsed.ToString() != str {
			t.Fatalf("%q: PURL %s is not normalized (%s)", s, str, parsed.ToString())
		}
	})
}
