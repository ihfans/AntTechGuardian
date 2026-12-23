// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestCompose(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{
			name: "images, build and variables",
			in: `name: demo
services:
  web:
    image: nginx:1.27-alpine
  db:
    image: "postgres:${PG_VERSION:-16.4}"
  cache:
    image: redis:${REDIS_TAG-7}${SUFFIX:+-alpine}
  app:
    build: .
    image: example/app:dev
  worker:
    build:
      context: ./worker
  queue:
    image: ${REGISTRY}/rabbitmq:3
  search:
    image: elasticsearch:${ES_VERSION}
  sidecar:
  digest:
    image: ghcr.io/owner/svc@` + sha256 + `
`,
			want: []string{
				"pkg pkg:docker/nginx@1.27-alpine prod L4",
				"pkg pkg:docker/owner/svc@" + sha256 + "?repository_url=ghcr.io prod L21 integrity",
				"pkg pkg:docker/postgres@16.4 prod L6",
				"pkg pkg:docker/redis@7 prod L8",
				"req ${REGISTRY}/rabbitmq:3 |  prod L16",
				"req docker.io/library/elasticsearch | elasticsearch:${ES_VERSION} prod L18",
			},
		},
		{
			name: "anchors, aliases and merge keys",
			in: `x-common: &common
  restart: always
  image: busybox:1.36
x-other: &other
  image: alpine:3
  environment: {A: "1"}
services:
  a:
    <<: *common
  b:
    <<: [*other, *common]
  c:
    <<: *common
    image: debian:12
  d: &d
    image: ubuntu:24.04
  e: *d
  f:
    <<: *common
    image: !reset null
  g:
    <<: *common
    build: ./g
`,
			want: []string{
				"pkg pkg:docker/alpine@3 prod L5",
				"pkg pkg:docker/busybox@1.36 prod L3",
				"pkg pkg:docker/busybox@1.36 prod L3",
				"pkg pkg:docker/debian@12 prod L14",
				"pkg pkg:docker/ubuntu@24.04 prod L16",
				"pkg pkg:docker/ubuntu@24.04 prod L16",
			},
		},
		{
			name: "no services",
			in:   "networks:\n  default: {}\n",
			want: nil,
		},
		{
			name: "null services",
			in:   "services:\n",
			want: nil,
		},
		{
			name: "merged services",
			in:   "x-s: &s\n  one:\n    image: alpine:3\nservices:\n  <<: *s\n  two:\n    image: debian:12\n",
			want: []string{"pkg pkg:docker/alpine@3 prod L3", "pkg pkg:docker/debian@12 prod L7"},
		},
		{
			name: "override tag",
			in:   "services:\n  a:\n    image: !override alpine:3\n",
			want: []string{"pkg pkg:docker/alpine@3 prod L3"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := summarize(t, "compose.yaml", tt.in)
			if err != nil {
				t.Fatal(err)
			}
			// Locations of the same package on the same line collapse.
			want := slices.Compact(slices.Clone(tt.want))
			if !slices.Equal(got, want) {
				t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
			}
		})
	}
}

func TestComposeErrors(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"empty", "", "empty Compose file"},
		{"invalid YAML", "services: [\n", "invalid YAML"},
		{"two documents", "services: {}\n---\nservices: {}\n", "one YAML document"},
		{"not a mapping", "- a\n", "must be a mapping"},
		{"services list", "services:\n  - web\n", "services must be a mapping"},
		{"service scalar", "services:\n  web: nginx\n", "must be a mapping"},
		{"duplicate key", "services:\n  web:\n    image: a\n    image: b\n", "duplicate key"},
		{"duplicate service", "services:\n  web: {}\n  web: {}\n", "duplicate key"},
		{"unknown tag", "services:\n  web:\n    image: !secret x\n", "tag"},
		{"image not a string", "services:\n  web:\n    image: [a]\n", "must be a string"},
		{"image null", "services:\n  web:\n    image:\n", "must be a string"},
		{"image empty", "services:\n  web:\n    image: ''\n", "empty"},
		{"invalid reference", "services:\n  web:\n    image: Nginx\n", "lowercase"},
		{"lone dollar", "services:\n  web:\n    image: nginx:$\n", "interpolation"},
		{"bad interpolation", "services:\n  web:\n    image: nginx:${1x}\n", "substitution"},
		{"unclosed interpolation", "services:\n  web:\n    image: nginx:${X\n", "closing brace"},
		{"escaped dollar", "services:\n  web:\n    image: $$HOME/app:1\n", "invalid registry"},
		{"merge of scalar", "services:\n  web:\n    <<: 1\n", "merge key"},
		{"NUL", "services: {}\x00\n", "NUL"},
		{"deep", "a: " + strings.Repeat("[", 80) + strings.Repeat("]", 80) + "\n", "deeper"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := summarize(t, "docker-compose.yml", tt.in)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v (result %v), want error containing %q", err, got, tt.want)
			}
		})
	}
}

// TestComposeAliasBomb checks that a document built to expand
// exponentially through aliases is read in bounded time and memory.
func TestComposeAliasBomb(t *testing.T) {
	var b strings.Builder
	b.WriteString("x0: &a0\n  image: alpine:3\n")
	for i := 1; i < 30; i++ {
		b.WriteString("x" + itoa(i) + ": &a" + itoa(i) + "\n  <<: [*a" + itoa(i-1) + ", *a" + itoa(i-1) + "]\n")
	}
	b.WriteString("services:\n  web: *a29\n")
	_, err := summarize(t, "compose.yaml", b.String())
	if err == nil || !strings.Contains(err.Error(), "merge keys are nested deeper") {
		t.Fatalf("err = %v, want merge depth error", err)
	}

	// Wide merges repeated over many services exhaust the file's budget.
	b.Reset()
	var refs []string
	for i := range 300 {
		b.WriteString("m" + itoa(i) + ": &m" + itoa(i) + " {k" + itoa(i) + ": 1}\n")
		refs = append(refs, "*m"+itoa(i))
	}
	b.WriteString("big: &big\n  <<: [" + strings.Join(refs, ", ") + "]\nservices:\n")
	for i := range 300 {
		b.WriteString("  s" + itoa(i) + ":\n    <<: *big\n")
	}
	if _, err := summarize(t, "compose.yaml", b.String()); err == nil || !strings.Contains(err.Error(), "expand to more than") {
		t.Fatalf("err = %v, want merge budget error", err)
	}

	b.Reset()
	b.WriteString("x0: &a0 [1,2,3,4,5,6,7,8,9]\n")
	for i := 1; i < 10; i++ {
		b.WriteString("x" + itoa(i) + ": &a" + itoa(i) + " [*a" + itoa(i-1) + ",*a" + itoa(i-1) + ",*a" + itoa(i-1) + ",*a" + itoa(i-1) + ",*a" + itoa(i-1) + ",*a" + itoa(i-1) + ",*a" + itoa(i-1) + ",*a" + itoa(i-1) + ",*a" + itoa(i-1) + "]\n")
	}
	b.WriteString("services:\n  web:\n    image: alpine:3\n")
	got, err := summarize(t, "compose.yaml", b.String())
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }
