// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// installs parses a Dockerfile and returns the files it names, and the entries
// for those it does not determine. Constraints files have "c:" in front, and a
// file to which some apply lists them.
func installs(t testing.TB, p, dockerfile string, files ...string) string {
	t.Helper()
	fsys := fstest.MapFS{p: {Data: []byte(dockerfile)}}
	for _, f := range files {
		fsys[f] = &fstest.MapFile{Data: []byte("x==1\n")}
	}
	res, err := Adapter{}.Parse(context.Background(), fsys, p)
	if err != nil {
		t.Fatalf("%s: %v", dockerfile, err)
	}
	var out []string
	for _, r := range res.Includes {
		s := fmt.Sprintf("%s:%d", r.Path, r.Location.Line)
		if r.Constraint {
			s = "c:" + s
		}
		out = append(out, strings.Join(append([]string{s}, r.Constraints...), " < "))
	}
	for _, r := range res.Requirements {
		if err := r.Validate(); err != nil {
			t.Error(err)
		}
		if r.Ecosystem == domain.EcosystemPyPI {
			out = append(out, r.Source)
		}
	}
	return strings.Join(out, "; ")
}

func TestInstalls(t *testing.T) {
	for name, tt := range map[string]struct {
		path, text string
		files      []string
		want       string
	}{
		"same directory": {text: "COPY . .\nRUN pip install -r deps.lst", files: []string{"deps.lst"}, want: "deps.lst:3"},
		"renamed":        {text: "COPY a/base.lst /tmp/r.txt\nRUN pip install -r /tmp/r.txt", files: []string{"a/base.lst"}, want: "a/base.lst:3"},
		"into a directory": {
			text:  "WORKDIR /srv\nCOPY a/x.lst a/y.lst ./req/\nRUN pip install -r req/y.lst",
			files: []string{"a/x.lst", "a/y.lst"}, want: "a/y.lst:4",
		},
		"pattern":          {text: "COPY a/*.lst /r/\nRUN pip install -r /r/x.lst", files: []string{"a/x.lst"}, want: "a/x.lst:3"},
		"whole directory":  {text: "ADD app /srv\nWORKDIR /srv\nRUN cd deps && pip install -r x", files: []string{"app/deps/x"}, want: "app/deps/x:4"},
		"exec form":        {text: "COPY x /x\nRUN [\"pip\", \"install\", \"-r\", \"/x\"]", files: []string{"x"}, want: "x:3"},
		"JSON copy":        {text: "COPY [\"a b\", \"/x\"]\nRUN pip install -r /x", files: []string{"a b"}, want: "a b:3"},
		"variables":        {text: "ARG D=/opt\nENV F=x.lst\nCOPY $F $D/\nRUN pip install -r $D/${F}", files: []string{"x.lst"}, want: "x.lst:5"},
		"bind mount":       {text: "RUN --mount=type=bind,source=x.lst,target=/r pip install -r /r", files: []string{"x.lst"}, want: "x.lst:2"},
		"here-document":    {text: "COPY x /x\nRUN <<EOF\npip install -r /x\nEOF", files: []string{"x"}, want: "x:3"},
		"other document":   {text: "COPY x /x\nRUN cat > /run <<EOF\npip install -r /x\nEOF", files: []string{"x"}},
		"context is above": {path: "docker/Dockerfile", text: "COPY x.lst /\nRUN pip install -r /x.lst", files: []string{"x.lst"}, want: "x.lst:3"},
		"nearest context": {
			path: "docker/Dockerfile", text: "COPY x.lst /\nRUN pip install -r /x.lst",
			files: []string{"docker/x.lst", "x.lst"}, want: "docker/x.lst:3",
		},
		"other stage": {
			text:  "WORKDIR /w\nCOPY x.lst r\nFROM base\nCOPY --from=build /w/r /tmp/q\nRUN pip install -r /tmp/q",
			files: []string{"x.lst"}, want: "x.lst:6",
		},
		"based on a stage": {text: "WORKDIR /w\nCOPY x.lst .\nFROM build\nRUN pip install -r x.lst", files: []string{"x.lst"}, want: "x.lst:5"},
		"of an image": {
			text:  "COPY --from=tools:1 /x.lst /x.lst\nRUN pip install -r /x.lst",
			files: []string{"x.lst"}, want: "-r /x.lst (not among the scanned files)",
		},
		"made in the image": {
			text: "COPY . /src\nRUN pip freeze > /r.txt && pip install -r /r.txt && pip install -r /r.txt",
			want: "-r /r.txt (not among the scanned files)",
		},
		"file next to a script": {
			text:  "COPY run.sh /app/\nRUN pip install -r /app/x.lst",
			files: []string{"run.sh"}, want: "-r /app/x.lst (not among the scanned files)",
		},
		"not known": {text: "ARG F\nCOPY . .\nRUN pip install -r $F", want: "-r $F (path not known)"},
		"source not known": {
			text: "ARG F\nCOPY $F /x\nRUN pip install -r /x", want: "-r /x (path not known)",
		},
		"URL": {
			text: "RUN pip install -r https://user:secret@example.invalid/r.txt?token=secret",
			want: "-r https://example.invalid/r.txt?... (never fetched)",
		},
		"leaves the context": {text: "COPY ../../x.lst /x\nRUN pip install -r /x", files: []string{"x.lst"}, want: "x.lst:3"},
		"uv pip sync": {
			text:  "COPY a.lst b.lst /r/\nRUN uv pip sync --system /r/a.lst /r/b.lst /r/c.lst",
			files: []string{"a.lst", "b.lst"}, want: "a.lst:3; b.lst:3; uv pip sync /r/c.lst (not among the scanned files)",
		},
		"pip-sync":           {text: "COPY a.lst /r\nRUN pip-sync /r", files: []string{"a.lst"}, want: "a.lst:3"},
		"pip-sync, no name":  {text: "WORKDIR /w\nCOPY a.txt requirements.txt\nRUN pip-sync", files: []string{"a.txt"}, want: "a.txt:4"},
		"pip-sync, not made": {text: "RUN pip-sync", want: "pip-sync requirements.txt (not among the scanned files)"},
		"constraints": {
			text:  "COPY a c1 c2 /\nRUN pip install -c /c2 -r /a -c /c1 -c /gone -c https://example.invalid/c -c $C",
			files: []string{"a", "c1", "c2"}, want: "c:c2:3; c:c1:3; a:3 < c1 < c2",
		},
		"constraints of one command": {
			text:  "COPY a c /\nRUN pip install -c /c -r /a\nRUN pip install -r /a",
			files: []string{"a", "c"}, want: "c:c:3; a:3 < c; a:4",
		},
		"constraints only": {text: "COPY c /\nRUN pip install -c /c x", files: []string{"c"}, want: "c:c:3"},
		"trigger for another file": {
			text:  "ONBUILD ARG F=x.lst\nONBUILD WORKDIR /w\nONBUILD COPY $F .\nONBUILD RUN pip install -r $F",
			files: []string{"x.lst"}, want: "x.lst:5",
		},
		"trigger, no such file": {
			text: "ONBUILD COPY x.lst /\nONBUILD RUN pip install -r /x.lst", want: "-r /x.lst (not among the scanned files)",
		},
		"trigger does not run in its own stage": {
			text:  "ONBUILD COPY x.lst /r\nRUN pip install -r /r\nFROM scratch",
			files: []string{"x.lst"}, want: "-r /r (not among the scanned files)",
		},
		"trigger in a stage": {
			text:  "WORKDIR /w\nONBUILD COPY x.lst r\nONBUILD RUN [\"pip\", \"install\", \"-r\", \"r\", \"-c\", \"/c\"]\nCOPY c /c\nFROM build\nRUN uv pip sync r",
			files: []string{"x.lst", "c"}, want: "c:c:4; x.lst:4 < c; x.lst:7",
		},
		"trigger runs once": {
			text:  "ONBUILD COPY x.lst /r\nFROM build AS b\nRUN rm /r\nFROM b AS c\nCOPY y.lst /r\nRUN pip install -r /r",
			files: []string{"y.lst"}, want: "y.lst:7",
		},
		"trigger, here-document": {
			text:  "ONBUILD COPY x.lst /r\nONBUILD RUN <<E\npip-sync /r\nE",
			files: []string{"x.lst"}, want: "x.lst:3",
		},
		"trigger, stage of another file": {
			text:  "COPY x.lst /r\nONBUILD COPY --from=0 /r /q\nONBUILD RUN pip install -r /q",
			files: []string{"x.lst"}, want: "-r /q (not among the scanned files)",
		},
		"trigger, bind mount": {
			text:  "ONBUILD RUN --mount=type=bind,source=x.lst,target=/r pip install -r /r",
			files: []string{"x.lst"}, want: "x.lst:2",
		},
		"trigger, not allowed": {text: "ONBUILD ONBUILD RUN pip install -r x\nONBUILD FROM pip\nONBUILD"},
		"no pip":               {text: "RUN npm install -r x"},
		"comment":              {text: "# pip install -r x\nRUN true"},
	} {
		if tt.path == "" {
			tt.path = "Dockerfile"
		}
		if got := installs(t, tt.path, "FROM python:3 AS build\n"+tt.text+"\n", tt.files...); got != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tt.want)
		}
	}
}

func TestTriggersBounded(t *testing.T) {
	text := "FROM a AS a\n" + strings.Repeat("ONBUILD RUN pip\n", 1000) + strings.Repeat("FROM a\n", 1000)
	_, err := Adapter{}.Parse(context.Background(), fstest.MapFS{"Dockerfile": {Data: []byte(text)}}, "Dockerfile")
	if err == nil || !strings.Contains(err.Error(), "ONBUILD instructions run") {
		t.Errorf("error %v", err)
	}
}

func TestInstallsBounded(t *testing.T) {
	var b strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&b, "FROM a AS s%d\n", i)
		for j := max(0, i-3); j < i; j++ {
			fmt.Fprintf(&b, "COPY --from=s%d / /\n", j)
		}
		fmt.Fprintf(&b, "ENV A%d=%s\nRUN pip install -r /x -r /y -r /z%d\n", i, strings.Repeat("x", 1000), i)
	}
	if got := installs(t, "Dockerfile", b.String()); !strings.Contains(got, "too many files are named") {
		t.Errorf("the limit is not reported: %.200s", got)
	}
}
