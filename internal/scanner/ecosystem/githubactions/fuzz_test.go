// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func fixtureSeeds(f *testing.F, workflows bool) {
	f.Helper()
	root := filepath.Join("..", "..", "..", "..", "testdata", "fixtures", "github-actions")
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		slash := filepath.ToSlash(p)
		if err != nil || d.IsDir() || !(Adapter{}).Handles(slash) || isWorkflow(slash) != workflows {
			return nil //nolint:nilerr // missing seeds are not an error
		}
		if data, err := os.ReadFile(p); err == nil { //nolint:gosec // test seed from the repository
			f.Add(data)
		}
		return nil
	})
}

func fuzzParse(t *testing.T, name string, data []byte) {
	res, err := Adapter{}.Parse(context.Background(), fstest.MapFS{name: {Data: data}}, name)
	if err != nil {
		return
	}
	lines := strings.Count(string(data), "\n") + strings.Count(string(data), "\r") + 1
	for _, k := range res.Graph.Keys() {
		p, _ := res.Graph.Package(k)
		if err := p.Validate(); err != nil {
			t.Fatalf("invalid package %s: %v", k, err)
		}
		if p.Relationship != domain.RelationshipDirect || len(p.Origins) == 0 {
			t.Fatalf("package %s: relationship %q, %d origins", k, p.Relationship, len(p.Origins))
		}
		if domain.ClassifyGitRef(p.Version) == domain.GitRefCommit && p.Unresolved {
			t.Fatalf("package %s: a commit is unresolved", k)
		}
		for _, o := range p.Origins {
			if o.Location.Line < 1 || o.Location.Line > lines {
				t.Fatalf("package %s: line %d of %d", k, o.Location.Line, lines)
			}
		}
	}
	for _, r := range res.Requirements {
		if err := r.Validate(); err != nil || r.Resolved() {
			t.Fatalf("requirement %+v: %v", r, err)
		}
	}
}

func FuzzWorkflow(f *testing.F) {
	for _, s := range []string{
		"jobs: {a: {steps: &s [{uses: a/b@v1}, {parallel: *s}]}}",
		"jobs:\n  a: &a\n    uses: a/b/.github/workflows/c.yml@v1 # v1\n  b: *a\n",
		"jobs: {a: {steps: [{uses: docker://a:1}, {uses: ./x}, {uses: $/y}]}}",
		"jobs: {a: {container: 'docker://a:1', services: {b: &b {image: 'x/${{ '}}' }}:1', credentials: {username: u, password: p}}, c: *b}}}",
		"env: {D: x}\njobs: {a: {steps: [{uses: actions/checkout@v4, with: {path: s}}, {run: 'cd s; pip install -r $D/${{ env.D }}/a', env: {D: '${{ env.D }}'}}]}}",
	} {
		f.Add([]byte(s))
	}
	fixtureSeeds(f, true)
	f.Fuzz(func(t *testing.T, data []byte) { fuzzParse(t, workflowFile, data) })
}

func FuzzAction(f *testing.F) {
	fixtureSeeds(f, false)
	f.Add([]byte("runs: {using: docker, image: 'docker://a:1'}"))
	f.Add([]byte("runs: {using: docker, image: ../Dockerfile}"))
	f.Fuzz(func(t *testing.T, data []byte) { fuzzParse(t, "action.yml", data) })
}

func FuzzReference(f *testing.F) {
	for _, s := range []string{"a/b@v1", "a/b/c@refs/heads/x", `a\b@` + sha, "docker://a", "./x", "$/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := parseReference(s)
		if err != nil || r.Kind != referenceRepository {
			return
		}
		again, err := parseReference(r.String())
		if err != nil || again != r {
			t.Fatalf("%q normalized to %q, which parses to %+v, %v", s, r.String(), again, err)
		}
		p, err := r.PURL()
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		parsed, err := domain.ParsePURL(p.ToString())
		if err != nil || parsed.ToString() != p.ToString() || parsed.Version != r.Ref {
			t.Fatalf("%q: PURL %s parses to %+v, %v", s, p.ToString(), parsed, err)
		}
	})
}
