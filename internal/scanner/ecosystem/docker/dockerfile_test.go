// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// summarize parses a file and renders its packages and requirements as
// sorted lines: "pkg <purl> <scope> L<line> [unresolved] [integrity]" and
// "req <name> | <specifier> <scope> L<line>".
func summarize(t *testing.T, file, content string) ([]string, error) {
	t.Helper()
	fsys := fstest.MapFS{file: {Data: []byte(content)}}
	res, err := Adapter{}.Parse(context.Background(), fsys, file)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, k := range res.Graph.Keys() {
		p, _ := res.Graph.Package(k)
		if p.Relationship != domain.RelationshipDirect {
			t.Errorf("%s: relationship %q, want direct", k, p.Relationship)
		}
		for _, l := range p.Locations {
			s := fmt.Sprintf("pkg %s %s L%d", k, scopeName(p.Scope), l.Line)
			if p.Unresolved {
				s += " unresolved"
			}
			if p.Integrity != "" {
				s += " integrity"
			}
			out = append(out, s)
		}
	}
	for _, r := range res.Requirements {
		if err := r.Validate(); err != nil {
			t.Errorf("invalid requirement %+v: %v", r, err)
		}
		out = append(out, fmt.Sprintf("req %s | %s %s L%d", r.Name, r.Specifier, scopeName(r.Scope), r.Location.Line))
	}
	slices.Sort(out)
	return out, nil
}

func scopeName(s domain.Scope) string {
	if s == domain.ScopeUnknown {
		return "unknown"
	}
	return string(s)
}

func TestDockerfile(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{
			name: "single stage",
			in:   "FROM alpine:3.20\nRUN apk add curl\n",
			want: []string{"pkg pkg:docker/alpine@3.20 prod L1"},
		},
		{
			name: "implicit latest and lower-case instruction",
			in:   "from nginx\n",
			want: []string{"pkg pkg:docker/nginx@latest prod L1 unresolved"},
		},
		{
			name: "digest",
			in:   "FROM gcr.io/distroless/static:nonroot@" + sha256 + "\n",
			want: []string{"pkg pkg:docker/distroless/static@" + sha256 + "?repository_url=gcr.io prod L1 integrity"},
		},
		{
			name: "multi-stage with copy, mount and frontend",
			in: "# syntax=docker/dockerfile:1\n" +
				"FROM golang:1.23 AS build\n" +
				"RUN --mount=type=cache,target=/go/pkg/mod --mount=type=bind,from=busybox:1.36,target=/bb go build\n" +
				"FROM build AS test\n" +
				"FROM gcr.io/distroless/base AS final\n" +
				"COPY --from=build /out /app\n" +
				"COPY --from=ghcr.io/owner/tool:2 /tool /tool\n" +
				"COPY --from=0 /x /x\n",
			want: []string{
				"pkg pkg:docker/busybox@1.36 dev L3",
				"pkg pkg:docker/distroless/base@latest?repository_url=gcr.io prod L5 unresolved",
				"pkg pkg:docker/docker/dockerfile@1 dev L1",
				"pkg pkg:docker/golang@1.23 dev L2",
				"pkg pkg:docker/owner/tool@2?repository_url=ghcr.io prod L7",
			},
		},
		{
			name: "final stage built on an earlier stage ships its base",
			in:   "FROM python:3.12-slim AS base\nFROM base AS final\nRUN true\n",
			want: []string{"pkg pkg:docker/python@3.12-slim prod L1"},
		},
		{
			name: "unused stage has unknown scope",
			in:   "FROM node:20 AS dev\nFROM node:20-alpine AS prod\n",
			want: []string{"pkg pkg:docker/node@20 unknown L1", "pkg pkg:docker/node@20-alpine prod L2"},
		},
		{
			name: "scratch and stage named like its image",
			in:   "FROM alpine AS alpine\nFROM scratch\nCOPY --from=alpine /etc/ssl /etc/ssl\n",
			want: []string{"pkg pkg:docker/alpine@latest dev L1 unresolved"},
		},
		{
			name: "ARG defaults and substitutions",
			in: "ARG NODE_VERSION=20.11.1\nARG VARIANT=\"alpine\"\nARG FULL=${NODE_VERSION}-${VARIANT}\n" +
				"ARG UNSET\nARG EMPTY=\n" +
				"FROM node:${FULL} AS a\n" +
				"FROM node:$NODE_VERSION AS b\n" +
				"FROM node:${UNSET:-18} AS c\n" +
				"FROM node:20${EMPTY:+-x}${EMPTY-} AS d\n" +
				"FROM node:${UNDECLARED:-16}${UNSET:+-slim} AS e\n" +
				"FROM 'node:22' AS f\n" +
				"FROM \"node:${NODE_VERSION}\" AS g\n",
			want: []string{
				"pkg pkg:docker/node@16 unknown L10",
				"pkg pkg:docker/node@18 unknown L8",
				"pkg pkg:docker/node@20 unknown L9",
				"pkg pkg:docker/node@20.11.1 prod L12",
				"pkg pkg:docker/node@20.11.1 prod L7",
				"pkg pkg:docker/node@20.11.1-alpine unknown L6",
				"pkg pkg:docker/node@22 unknown L11",
			},
		},
		{
			name: "unresolved references",
			in: "ARG TAG\nARG REG\nARG IMAGE=${REG}/app\n" +
				"FROM node:${TAG} AS a\n" +
				"FROM ${REG}/node:20 AS b\n" +
				"FROM $IMAGE AS c\n" +
				"FROM golang:1.23-${TARGETARCH} AS d\n" +
				"FROM node:${TAG:?TAG} AS e\n" +
				"FROM node:${TAG#v} AS f\n" +
				"FROM alpine\n",
			want: []string{
				"pkg pkg:docker/alpine@latest prod L10 unresolved",
				"req $IMAGE |  unknown L6",
				"req ${REG}/node:20 |  unknown L5",
				"req docker.io/library/golang | golang:1.23-${TARGETARCH} unknown L7",
				"req docker.io/library/node | node:${TAG#v} unknown L9",
				"req docker.io/library/node | node:${TAG:?TAG} unknown L8",
				"req docker.io/library/node | node:${TAG} unknown L4",
			},
		},
		{
			name: "stage chosen by a platform argument",
			in: "ARG BASE\nFROM alpine:3 AS bin-linux\nFROM debian:12 AS bin-darwin\nFROM golang:1 AS tools\n" +
				"FROM bin-$TARGETOS AS bin\nFROM ${BASE} AS other\nFROM bin\n",
			want: []string{
				"pkg pkg:docker/alpine@3 prod L2",
				"pkg pkg:docker/debian@12 prod L3",
				"pkg pkg:docker/golang@1 unknown L4",
				"req ${BASE} |  unknown L6",
			},
		},
		{
			name: "platform arguments cannot be given a default",
			in:   "ARG TARGETOS=linux\nFROM alpine:3-${TARGETOS}\n",
			want: []string{"req docker.io/library/alpine | alpine:3-${TARGETOS} prod L2"},
		},
		{
			name: "global ARG after FROM does not apply",
			in:   "ARG V=1\nFROM alpine:${V} AS a\nARG V=2\nFROM alpine:${V}\n",
			want: []string{"pkg pkg:docker/alpine@1 prod L2", "pkg pkg:docker/alpine@1 prod L4"},
		},
		{
			name: "redeclared ARG keeps its default",
			in:   "ARG V=1\nARG V\nFROM alpine:${V}\n",
			want: []string{"pkg pkg:docker/alpine@1 prod L3"},
		},
		{
			name: "continuations, comments, directives",
			in: "# escape=`\n# a comment\n\nFROM `\n  # inner comment\n\n  mcr.microsoft.com/windows/servercore:ltsc2022 `\n  AS base\n" +
				"RUN echo \\\nFROM evil `\n AS x\nRUN echo `\nFROM evil2\n",
			want: []string{
				"pkg pkg:docker/evil@latest prod L10 unresolved",
				"pkg pkg:docker/windows/servercore@ltsc2022?repository_url=mcr.microsoft.com unknown L4",
			},
		},
		{
			name: "directive after a comment is a comment",
			in:   "# hello\n# escape=`\nFROM alpine:3 \\\n  AS a\n",
			want: []string{"pkg pkg:docker/alpine@3 prod L3"},
		},
		{
			name: "here-documents are skipped",
			in: "FROM alpine:3 AS a\nRUN <<EOF bash\nFROM evil:1\nCOPY --from=evil2 / /\nEOF\n" +
				"COPY <<-\"X1\" <<'X2' /dst/\n\tFROM evil:3\n\tX1\nFROM evil:4\nX2\n" +
				"RUN echo \"<<NOTDOC\" && cat <<<word\n" +
				"RUN [\"sh\", \"-c\", \"cat <<E\"]\n" +
				"ONBUILD RUN <<EOT\nFROM evil:5\nEOT\n" +
				"FROM busybox:1\n",
			want: []string{"pkg pkg:docker/alpine@3 unknown L1", "pkg pkg:docker/busybox@1 prod L16"},
		},
		{
			name: "unterminated continuation at end of file",
			in:   "FROM alpine:3\nRUN echo \\",
			want: []string{"pkg pkg:docker/alpine@3 prod L1"},
		},
		{
			name: "byte order mark and CRLF",
			in:   "\xef\xbb\xbfFROM alpine:3\r\nRUN true\r\n",
			want: []string{"pkg pkg:docker/alpine@3 prod L1"},
		},
		{
			name: "same image in two roles",
			in:   "FROM alpine:3 AS a\nFROM debian:12\nCOPY --from=alpine:3 /x /x\n",
			want: []string{"pkg pkg:docker/alpine@3 prod L1", "pkg pkg:docker/alpine@3 prod L3", "pkg pkg:docker/debian@12 prod L2"},
		},
		{
			name: "scratch only",
			in:   "FROM scratch\nCOPY app /\n",
			want: nil,
		},
		{
			name: "mount from stage and cache without from",
			in:   "FROM alpine:3 AS tools\nFROM debian:12\nRUN --mount=from=tools,target=/t --mount=type=secret,id=x --mount=type=cache,from=scratch,target=/c true\n",
			want: []string{"pkg pkg:docker/alpine@3 dev L1", "pkg pkg:docker/debian@12 prod L2"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := summarize(t, "Dockerfile", tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(tt.want, "\n  "))
			}
		})
	}
}

func TestDockerfileErrors(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"empty", "", "no instructions"},
		{"comments only", "# x\n\n", "no instructions"},
		{"arg only", "ARG X=1\n", "no FROM"},
		{"instruction before FROM", "RUN true\nFROM alpine\n", "before the first FROM"},
		{"unknown instruction", "FROM alpine\n{% if x %}\n", "unknown instruction"},
		{"template", "FROM {{ .Image }}\n", "FROM requires"},
		{"invalid reference", "FROM Alpine:3\n", "lowercase"},
		{"invalid tag", "FROM alpine:3:4\n", "invalid"},
		{"bad digest", "FROM alpine@sha256:123\n", "digest"},
		{"too many FROM arguments", "FROM alpine AS a b\n", "one or three"},
		{"bad stage name", "FROM alpine AS 1st\n", "invalid name"},
		{"duplicate stage", "FROM alpine AS a\nFROM debian AS A\n", "duplicate build stage"},
		{"forward stage reference", "FROM later AS first\nFROM alpine AS later\n", "only defined later"},
		{"copy from later stage", "FROM alpine AS a\nCOPY --from=b / /\nFROM alpine AS b\n", "not defined before"},
		{"copy from current stage", "FROM alpine AS a\nCOPY --from=a / /\n", "not defined before"},
		{"copy from bad index", "FROM alpine\nCOPY --from=1 / /\n", "index"},
		{"copy from variable", "ARG S=a\nFROM alpine AS a\nFROM alpine\nCOPY --from=$S / /\n", "variables"},
		{"copy from invalid image", "FROM alpine\nCOPY --from=Bad:1 / /\n", "lowercase"},
		{"copy from twice", "FROM alpine AS a\nFROM alpine\nCOPY --from=a --from=a / /\n", "twice"},
		{"copy unknown flag", "FROM alpine\nCOPY --image=x / /\n", "unknown flag"},
		{"run unknown flag", "FROM alpine\nRUN --from=x true\n", "unknown flag"},
		{"from unknown flag", "FROM --pull alpine\n", "unknown flag"},
		{"mount from variable", "FROM alpine\nRUN --mount=from=$X,target=/x true\n", "variables"},
		{"secret mount from", "FROM alpine\nRUN --mount=type=secret,from=alpine true\n", "cannot have from"},
		{"mount from later stage", "FROM alpine AS a\nRUN --mount=from=b,target=/b true\nFROM alpine AS b\n", "not defined before"},
		{"blank base", "ARG E=\nFROM ${E}\n", "blank"},
		{"bad substitution", "FROM alpine:${\n", "closing brace"},
		{"unterminated quote", "FROM \"alpine\n", "double-quote"},
		{"unterminated heredoc", "FROM alpine\nRUN <<EOF\necho\n", "unterminated here-document"},
		{"duplicate escape directive", "# escape=`\n# escape=\\\nFROM alpine\n", "only one escape"},
		{"invalid escape", "# escape=x\nFROM alpine\n", "invalid escape"},
		{"custom frontend", "# syntax=example.com/my/frontend:1\nFROM alpine\n", "frontend"},
		{"bad frontend reference", "# syntax=Bad\nFROM alpine\n", "syntax directive"},
		{"NUL byte", "FROM alpine\x00\n", "NUL"},
		{"long line", "FROM alpine\nRUN " + strings.Repeat("x", maxPhysicalLine) + "\n", "longer than"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := summarize(t, "Dockerfile", tt.in)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v (result %v), want error containing %q", err, got, tt.want)
			}
		})
	}
}

func TestHandles(t *testing.T) {
	for _, p := range []string{
		"Dockerfile", "a/b/dockerfile", "DOCKERFILE", "Dockerfile.prod", "build/api.Dockerfile",
		"Containerfile", "Containerfile.dev", "x.containerfile",
		"docker-compose.yml", "docker-compose.override.yaml", "docker-compose-dev.yml",
		"compose.yaml", "compose.yml", "compose.prod.yaml", "svc/compose.override.yml",
		"Dockerfile.", ".dockerfile", "compose..yml",
	} {
		if !(Adapter{}).Handles(p) {
			t.Errorf("Handles(%q) = false", p)
		}
		if f, ok := scanner.Classify(p); !ok || f.Ecosystem != domain.EcosystemContainerImage {
			t.Errorf("scanner.Classify(%q) = %+v, %v; want a container image format", p, f, ok)
		}
	}
	for _, p := range []string{
		"Dockerfile.dockerignore", "api.Dockerfile.dockerignore", "Containerfile.containerignore",
		"mydockerfile", "dockerfiles", "compose.json", "composer.yaml", "compose-dev.yml",
		"internal/docker/dockerfile.go", "Dockerfile.md", "dockerfile.py",
		"docker-compose.json", "compose", ".dockerignore", "README.md",
	} {
		if (Adapter{}).Handles(p) {
			t.Errorf("Handles(%q) = true", p)
		}
		if f, ok := scanner.Classify(p); ok && f.Ecosystem == domain.EcosystemContainerImage {
			t.Errorf("scanner.Classify(%q) = %+v; want no container image format", p, f)
		}
	}
}
