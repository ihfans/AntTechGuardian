// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// TestImageErrors: an image that cannot be read with certainty is an error,
// never a missing entry.
func TestImageErrors(t *testing.T) {
	job := func(s string) string { return "jobs:\n  a:\n    " + s + "\n" }
	docker := func(s string) string { return "runs:\n  using: docker\n  " + s + "\n" }
	for _, tc := range []struct{ name, data, want string }{
		{workflowFile, job("container: [alpine]"), "line 3: container must be a string"},
		{workflowFile, job("container: {env: {a: b}}"), "line 3: container has no image"},
		{workflowFile, job("container: {image: [a]}"), "container must be a string"},
		{workflowFile, job("container: {Image: a}"), `must be written "image"`},
		{workflowFile, job("Container: a"), `must be written "container"`},
		{workflowFile, job("container: Alpine"), "must be lowercase"},
		{workflowFile, job("container: 'alpine:'"), "invalid tag"},
		{workflowFile, job("container: 'alpine:${{ matrix.tag'"), "expression without an end"},
		{workflowFile, job("services: [a]"), "services must be a mapping"},
		{workflowFile, job("services: postgres"), "services must be a mapping"},
		{workflowFile, job("services: {db: {ports: [a]}}"), `service "db" has no image`},
		{workflowFile, job("services: {db: {image: a b}}"), `line 3: service "db": invalid image name`},
		{"action.yml", docker("main: x"), "line 2: a Docker action needs an image"},
		{"action.yml", docker("image: ''"), "a Docker action needs an image"},
		{"action.yml", docker("image: [a]"), "runs.image must be a string"},
		{"action.yml", docker("image: alpine:3.20"), "neither the path of a Dockerfile nor"},
		{"action.yml", docker("image: 'docker://a:${{ inputs.tag }}'"), "contains an expression"},
		{"action.yml", docker("image: docker://"), "empty image reference"},
	} {
		res, err := parseFile(t, tc.name, tc.data)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %q: err = %v (result %+v), want %q", tc.name, tc.data, err, res, tc.want)
		}
	}
}

// TestImageExpressions: what an expression decides stays visible.
func TestImageExpressions(t *testing.T) {
	long := "${{ '" + strings.Repeat("x", 2*maxReferenceLength) + "' }}"
	for in, want := range map[string][2]string{
		"${{ matrix.image }}":               {"${{ matrix.image }}", ""},
		"alpine:${{ matrix.tag }}":          {"docker.io/library/alpine", "alpine:${{ matrix.tag }}"},
		"docker://o/a@${{ env.DIGEST }}":    {"docker.io/o/a", "o/a@${{ env.DIGEST }}"},
		"o/a:1-${{ a }}-${{ '}}' }}":        {"docker.io/o/a", "o/a:1-${{ a }}-${{ '}}' }}"},
		"o/${{ a }}:1":                      {"o/${{ a }}:1", ""},
		"${{ a }}/b:1@sha256:0":             {"${{ a }}/b:1@sha256:0", ""},
		"user:secret@${{ env.HOST }}/a":     {"docker.io/library/user", "...@${{ env.HOST }}/a"},
		"${{ env.X || 'user:secret@h/a' }}": {"${{ env.X || ...@h/a' }}", ""},
		"${{ a\n  || b }}":                  {"${{ a || b }}", ""},
		long:                                {long[:maxReferenceLength] + "...", ""},
	} {
		w := newWalker(t.Context())
		res := &domain.ParseResult{Graph: domain.NewDependencyGraph()}
		if err := w.container(imageEntry(in), "container"); err != nil || len(w.images) != 1 {
			t.Errorf("%q: %v, %+v", in, err, w.images)
			continue
		}
		if err := w.images[0].addTo(res, fstest.MapFS{}, workflowFile); err != nil || len(res.Requirements) != 1 || res.Graph.Len() != 0 {
			t.Errorf("%q: %v, %+v", in, err, res)
			continue
		}
		r := res.Requirements[0]
		if r.Name != want[0] || r.Specifier != want[1] || r.Validate() != nil || r.Ecosystem != domain.EcosystemContainerImage {
			t.Errorf("%q: %+v, want %q", in, r, want)
		}
	}
}

// TestDockerActionFile: the Dockerfile of an action is first-party code only
// when the scan reads it.
func TestDockerActionFile(t *testing.T) {
	files := fstest.MapFS{"Dockerfile": {}, "a/Dockerfile": {}, "a/b.Dockerfile": {}, "a/MyDockerfile": {}, "a/Dockerfile.sh": {}, "a/dir/Dockerfile/x": {}}
	for image, scanned := range map[string]bool{
		"Dockerfile": true, "./Dockerfile": true, "../Dockerfile": true, "b.Dockerfile": true,
		"none/Dockerfile": false, "../../Dockerfile": false, "/Dockerfile": false, "dir/Dockerfile": false,
		"MyDockerfile": false, "Dockerfile.sh": false, // names the scan does not read
	} {
		files["a/action.yml"] = &fstest.MapFile{Data: []byte("runs: {using: Docker, image: " + image + "}\n")}
		res, err := Adapter{}.Parse(t.Context(), files, "a/action.yml")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range res.Requirements {
			got = append(got, string(r.Kind)+" "+r.Source)
		}
		var want []string
		if !scanned {
			want = []string{"path " + image}
		}
		if !slices.Equal(got, want) || res.Graph.Len() != 0 {
			t.Errorf("%s: %v, want %v", image, got, want)
		}
	}
}

// imageEntry is a "container" key with the value s.
func imageEntry(s string) entry {
	return entry{
		key: &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "container", Line: 1},
		val: &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Line: 1},
	}
}
