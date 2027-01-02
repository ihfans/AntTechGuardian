// SPDX-License-Identifier: AGPL-3.0-or-later

package pipinstall

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func readable(s string) string { return strings.ReplaceAll(s, Unknown, "?") }

func vars(m map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := m[name]
		return v, ok
	}
}

// files lists the files that the commands of a script name: what they install,
// and constraints with "c:" in front. The readings of a name are separated by
// "|".
func files(installs []Install) string {
	var out []string
	for _, in := range installs {
		for _, r := range in.Files {
			out = append(out, readable(strings.Join(r.Paths, "|")))
		}
		for _, r := range in.Constraints {
			out = append(out, "c:"+readable(strings.Join(r.Paths, "|")))
		}
	}
	return strings.Join(out, " ")
}

func TestInstalls(t *testing.T) {
	env := Env{
		Dir: "/w", Var: vars(map[string]string{"REQ": "env.txt", "PIP": "python -m pip"}),
		Expr: func(e string) string {
			if e == "github.workspace" {
				return "/w"
			}
			return Unknown
		},
	}
	for script, want := range map[string]string{
		"pip install -r a.txt": "/w/a.txt",
		"pip3.12 install --no-cache-dir -U -r a.txt -r b.lst flask": "/w/a.txt /w/b.lst",
		"python3 -m pip -q install --requirement=a":                 "/w/a",
		"python -m pip --timeout 10 install --requirement a":        "/w/a",
		"uv pip install --system -r a":                              "/w/a",
		"pip install -ra.txt":                                       "/w/a.txt",
		"pip install -qUr a.txt":                                    "/w/a.txt",
		"sudo -H /opt/venv/bin/pip install -r /tmp/a.txt":           "/tmp/a.txt",
		"pip download -r a && pip wheel -r b":                       "/w/a /w/b",
		"pip install -c c.txt -e . flask":                           "c:/w/c.txt",
		"pip install -cc.txt -r a --constraint=b --constraint d":    "/w/a c:/w/c.txt c:/w/b c:/w/d",
		"uv pip install -r a --constraints b -qc d":                 "/w/a c:/w/b c:/w/d",
		"pip install --build-constraint b -r a":                     "/w/a",
		"uv pip install --override o -b b --excludes e -r a":        "/w/a",
		"pip install -r a -c":                                       "/w/a",
		"pip uninstall -c a; pip config set -c b":                   "",
		"uv pip sync a.txt b.lst":                                   "/w/a.txt /w/b.lst",
		"uv --quiet pip sync --system -p 3.12 a -c b":               "/w/a c:/w/b",
		"uv pip sync --constraint=b --index-url https://x a":        "/w/a c:/w/b",
		"uv pip sync -p3.12 --python=3.12 --target t -- -a":         "/w/-a",
		"uv pip sync":                                         "",
		"uv pip sync --help":                                  "",
		"uv pip compile a | uv pip sync -":                    "/w/-",
		"cd sub && uv pip sync $REQ":                          "/w/sub/env.txt",
		"uv pip sync $OTHER":                                  "?",
		"uv sync; uv pip compile a.in -o a; pip-compile a.in": "",
		"pip-sync":               "/w/requirements.txt",
		"sudo pip-sync -q":       "/w/requirements.txt",
		"pip-sync a.txt dev.txt": "/w/a.txt /w/dev.txt",
		"/v/bin/pip-sync --pip-args '--no-deps' -f x --force a":       "/w/a",
		"python -m piptools sync a; uvx --from pip-tools pip-sync b":  "/w/a /w/b",
		"pip-sync --help; pip-sync --version; echo pip-sync":          "",
		"command -v pip-sync || pip install pip-tools":                "",
		"if ! which pip-sync; then cp pip-sync /bin/; fi":             "",
		"git commit -m 'run pip-sync'; x 'with pip-sync'":             "",
		"pip install -- -r a":                                         "",
		"pip install -r":                                              "",
		"pip list; apt install pip wheel; pip uninstall -r a.txt":     "",
		"echo pip install -r a":                                       "",
		"echo \"pip install -r a\"; git commit -m 'pip install -r b'": "",
		"# pip install -r a\npip install -r b # -r c":                 "/w/b",
		"pip install -r a#b":                                          "/w/a#b",
		"pip install \\\n  -r a \\\r\n  -r b":                         "/w/a /w/b",
		"pip install `\n  -r a":                                       "/w/a",
		"pip install -r 'a b.txt' -r \"c d\" -r e\\ f":                "/w/a b.txt /w/c d /w/e/ f|/w/e f",
		"pip install -r requirements\\win.txt":                        "/w/requirements/win.txt|/w/requirementswin.txt",
		"pip install -r %REQ%":                                        "?",
		"cd sub && pip install -r a":                                  "/w/sub/a",
		"(cd sub && pip install -r a); pip install -r b":              "/w/sub/a /w/b",
		"cd sub\npip install -r ../a\ncd -\npip install -r b":         "/w/a /w/b",
		"pushd x; pip install -r a; popd; pip install -r b":           "/w/x/a /w/b",
		"cd $DIR; pip install -r a; cd /x; pip install -r a":          "?/a /x/a",
		"cd; pip install -r a":                                        "?/a",
		"if [ -f a ]; then pip install -r a; fi":                      "/w/a",
		"test -f a && VIRTUAL_ENV=.venv pip install -r a || true":     "/w/a",
		"$PIP install -r a; ${PIP} install -r b":                      "/w/a /w/b",
		"$MY_PIP install -r a; $OTHER install -r b":                   "/w/a",
		"pip install -r $REQ -r \"${REQ}\" -r '$REQ'":                 "/w/env.txt /w/env.txt /w/$REQ",
		"F=x.txt; pip install -r $F; F=y.txt; pip install -r $F":      "/w/x.txt ?",
		"export F=x.txt; pip install -r $F":                           "/w/x.txt",
		"for REQ in a b; do pip install -r $REQ; done":                "?",
		"pip install -r ${REQ:-a} -r $(ls) -r `ls` -r *.txt -r ~/a":   "? ? ? ? ?",
		"pip install -r <(pip freeze) > log 2>&1":                     "?",
		"pip freeze > a.txt 2>/dev/null; pip install -r a.txt":        "/w/a.txt",
		"pip install -r ${{ github.workspace }}/a -r ${{ matrix.f }}": "/w/a ?",
		"pip install -r https://user:pw@example.invalid/a.txt":        "?",
		"bash -ec 'cd s && pip install -r a'; pip install -r b":       "/w/s/a /w/b",
		"cat > run.sh <<'X'\npip install -r a\nX\npip install -r b":   "/w/b",
		"pip install -r C:\\a.txt":                                    "?|?",
		"pip install -r 'a":                                           "?",
	} {
		if s := files(Installs(script, env)); s != want {
			t.Errorf("%q:\n got %s\nwant %s", script, s, want)
		}
	}
}

func TestInstallsOffset(t *testing.T) {
	script := "cd x\n  pip install -r 'a b'\n"
	want := []Install{{Files: []Ref{{Option: "-r", Raw: "'a b'", Paths: []string{"/x/a b"}, Offset: strings.Index(script, "'a")}}}}
	if diff := cmp.Diff(want, Installs(script, Env{Dir: "/"})); diff != "" {
		t.Error(diff)
	}
	got := ArgsInstalls([]string{"pip", "install", "-r", "$A"}, Env{Dir: "/", Var: vars(map[string]string{"A": "x"})})
	if diff := cmp.Diff([]Install{{Files: []Ref{{Option: "-r", Raw: "$A", Paths: []string{"/$A"}}}}}, got); diff != "" {
		t.Error(diff)
	}
}

func TestInstallsBounded(t *testing.T) {
	for name, script := range map[string]string{
		"refs":     "pip install" + strings.Repeat(" -r a", 200_000),
		"both":     "uv pip sync" + strings.Repeat(" a -c b", 200_000),
		"syncs":    strings.Repeat("pip-sync\n", 50_000),
		"options":  "uv pip sync " + strings.Repeat("-", 300_000) + strings.Repeat(" -q", 100_000),
		"commands": strings.Repeat("pip install -r a\n", 50_000),
		"nested":   strings.Repeat("sh -c 'pip install ", 50_000),
		"growing":  strings.Repeat("A=$A$A$A;", 100_000) + "A=x;pip install -r $A",
		"parens":   "pip " + strings.Repeat("(", 500_000),
		"doubled":  "A=xxxx;" + strings.Repeat("B=$A$A;C=$B$B;", 50_000) + "pip install -r $C",
		"heredocs": "pip " + strings.Repeat("<<a ", 200_000) + "\n" + strings.Repeat("x\n", 50_000),
	} {
		got := 0
		for _, in := range Installs(script, Env{Dir: "/"}) {
			got += len(in.Files) + len(in.Constraints)
		}
		if got > maxRefs+1 {
			t.Errorf("%s: %d files", name, got)
		}
	}
}

func FuzzInstalls(f *testing.F) {
	for _, s := range []string{
		"cd a && pip install -r b.txt", "pip install -r \"${{ env.X }}\"\n", "PIP=pip; $PIP install -qr <(x) 2>&1",
		"sh -c \"pip install -r 'x'\"", "cat <<-E\n\tE\npip install -r a\\b", "for f in a; do pip install -r $f; done",
		"uv pip sync -qc 'a' --constraint=b -- c; pip-sync -fx", "python -m piptools sync \"a\"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, script string) {
		env := Env{Dir: "/w", Var: vars(map[string]string{"X": "x"}), Expr: func(string) string { return Unknown }}
		var refs []Ref
		for _, in := range Installs(script, env) {
			if len(in.Files)+len(in.Constraints) == 0 {
				t.Fatal("a command without files")
			}
			refs = append(append(refs, in.Files...), in.Constraints...)
		}
		for _, r := range refs {
			if r.Offset < 0 || r.Offset > len(script) || len(r.Paths) == 0 {
				t.Fatalf("invalid reference %+v", r)
			}
			for _, p := range r.Paths {
				if !strings.HasPrefix(p, "/") && !strings.Contains(p, Unknown) {
					t.Fatalf("%q is not absolute", p)
				}
			}
			if s := shown(r); len(s) > maxRaw+20 {
				t.Fatalf("name of %d bytes", len(s))
			}
		}
	})
}
