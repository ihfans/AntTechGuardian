// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
)

func TestRequirementsKind(t *testing.T) {
	for p, want := range map[string]requirementsKind{
		"requirements.txt":                     isRequirements,
		"requirements/requirements-dev.txt":    isRequirements,
		"requirements-constraints.txt":         isRequirements,
		"dev_requirements.txt":                 maybeRequirements,
		"a/test-requirements.txt":              maybeRequirements,
		"dev.requirements.txt":                 maybeRequirements,
		"doc-requirements-py3.txt":             maybeRequirements,
		"Requirements.txt":                     maybeRequirements,
		"requirement.txt":                      maybeRequirements,
		"requirements/prod.txt":                maybeRequirements,
		"a/Requirements/edx/base.txt":          maybeRequirements,
		"requirements/constraints.txt":         maybeConstraints,
		"requirements/dev-constraints.txt":     maybeConstraints,
		"requirements/constraints/py312.txt":   maybeConstraints,
		"test-requirements-constraints.txt":    maybeConstraints,
		"requirements/unconstrained.txt":       maybeRequirements,
		"constraints.txt":                      notRequirements,
		"prod.txt":                             anyText,
		"deps/prod.in":                         anyText,
		"requirements.in":                      maybeRequirements,
		"requirements/prod.in":                 maybeRequirements,
		"requirements/constraints.in":          maybeConstraints,
		"requirements.lock":                    maybeRequirements,
		"requirements-dev.lock":                maybeRequirements,
		"deps/constraints.in":                  notRequirements,
		"lib/site-packages/a/vendor.txt":       notRequirements,
		"requirements/README.md":               notRequirements,
		"my-requirements/prod.txt":             anyText,
		"app.egg-info/requires.txt":            notRequirements,
		"requirements/pyproject.toml":          notRequirements,
		"dev_requirements.txt.bak":             notRequirements,
		"Pipfile":                              notRequirements,
		"src/requirements.txt/not-a-text.json": notRequirements,
	} {
		if got := requirementsKindOf(p); got != want {
			t.Errorf("requirementsKindOf(%q) = %d, want %d", p, got, want)
		}
	}
}

func TestLooksLikeRequirements(t *testing.T) {
	prose := "Functional requirements\n\nThe system must store orders for 10 years. Every order has an owner.\nUsers and/or admins can export them.\n"
	for name, tt := range map[string]struct {
		text string
		want bool
	}{
		"empty":                {"", true},
		"comments":             {"# nothing yet\n\n", true},
		"pin":                  {"django==4.2.10\n", true},
		"names":                {"pytest\nblack\n", true},
		"range":                {"django >= 4, < 5  # why\n", true},
		"include":              {"-r base.txt\n", true},
		"glued include":        {"-rbase.txt\n", true},
		"index":                {"--index-url https://example.invalid/simple\n", true},
		"editable":             {"-e .\n", true},
		"repository":           {"git+https://example.invalid/a.git@main#egg=a\n", true},
		"archive":              {"https://example.invalid/a.zip ; python_version < '3'\n", true},
		"local":                {"./vendor/a\n", true},
		"direct reference":     {"a[x] @ https://example.invalid/a.zip\n", true},
		"hashes":               {"a \\\n  --hash=sha256:00\n", true},
		"variable":             {"${PACKAGE}==1.0\n", true},
		"CRLF":                 {"a==1\r\nb\r\n", true},
		"UTF-16":               {"\xff\xfea\x00=\x00=\x001\x00\n\x00", true},
		"NUL":                  {"a\x00b c d", true},
		"broken pin":           {"django==4.2.10 oops\n", true},
		"broken after prose":   {prose + "\ndjango==4.2.10\n", true},
		"conda":                {"numpy=1.26.4=py312_0\n", true},
		"pip list":             {"Package Version\n------- -------\nDjango 4.2.10\nsix 1.16.0\n", true},
		"no version":           {"django==\n", true},
		"quoted":               {"\"django==4.2.10\",\n", true},
		"template":             {"{% if x %}\npsycopg2\n{% endif %}\n", true},
		"merge conflict":       {"<<<<<<< HEAD\na\n=======\nb\n>>>>>>> other\n", true},
		"exporter warning":     {"Warning: the export plugin will not be installed by default.\nflask==3.0.0 ; python_version >= '3.8'\n", true},
		"half":                 {"flask\nthis is not a requirement\n", true},
		"prose":                {prose, false},
		"prose with a link":    {"See https://example.invalid/requirements for the list.\n", false},
		"prose with a slash":   {"Install the client and/or the server\n", false},
		"prose with a version": {"To run this you need a recent system.\nPython 3.8 or later is needed.\nInstall it with your package manager.\n", false},
		"definitions":          {"Storage - 20 GB\nMemory - 8 GB\n", false},
		"bullets":              {"System:\n- Python >= 3.8\n- PostgreSQL >= 12\n", false},
		"underlined title":     {"The title\n=========\nSome words follow here.\n", false},
		"signing requirement":  {"anchor apple generic and (identifier \"a.b\" or identifier \"c.d\") and certificate leaf[subject.OU] = \"5NZ4\"\n", false},
		"code":                 {"if (x == y) {\nx == y || z\nreturn 1;\n}\n", false},
	} {
		if got := looksLikeRequirements([]byte(tt.text)); got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
}

func TestSharedNames(t *testing.T) {
	const prose = "The system must store orders for ten years.\n"
	for _, p := range []string{"dev_requirements.txt", "requirements/notes.txt", "requirements/constraints.txt"} {
		if _, err := parseMap(t, map[string]string{p: prose}, p); !errors.Is(err, domain.ErrNotDependencyFile) {
			t.Errorf("%s: err = %v, want ErrNotDependencyFile", p, err)
		}
		// What looks like requirements must stay visible.
		_, err := parseMap(t, map[string]string{p: "django==4.2.10\n" + prose}, p)
		if err == nil || errors.Is(err, domain.ErrNotDependencyFile) || !strings.Contains(err.Error(), p+":2") {
			t.Errorf("%s: err = %v, want a parse error in line 2", p, err)
		}
	}
	// The usual name leaves no doubt.
	if _, err := parseMap(t, map[string]string{"requirements.txt": prose}, "requirements.txt"); err == nil || errors.Is(err, domain.ErrNotDependencyFile) {
		t.Errorf("requirements.txt: err = %v, want a parse error", err)
	}
}

func TestConstraintsFile(t *testing.T) {
	files := map[string]string{
		"requirements/constraints.txt": "a==1.0\nb==2.0\n",
		"requirements/prod.txt":        "-c constraints.txt\na\n",
		"requirements/all.txt":         "-r constraints.txt\n",
		"requirements/both.txt":        "-c prod.txt\n-r prod.txt\n",
	}
	for p, want := range map[string]string{
		"requirements/constraints.txt": "",
		"requirements/prod.txt":        "pkg:pypi/a@1.0",
		"requirements/all.txt":         "pkg:pypi/a@1.0 pkg:pypi/b@2.0",
		// Constraints first must not hide the requirements.
		"requirements/both.txt": "pkg:pypi/a@1.0",
	} {
		res := mustParse(t, files, p)
		if got := keys(res); got != want {
			t.Errorf("%s: packages %q, want %q", p, got, want)
		}
		if want == "" && len(res.Requirements) != 0 {
			t.Errorf("%s: requirements %+v, want none", p, res.Requirements)
		}
	}
}

// TestSiblingNames: only a file that lists requirements is a reason to
// believe that a manifest without its own list is accounted for.
func TestSiblingNames(t *testing.T) {
	const code = "from setuptools import setup\nsetup(install_requires=read())\n"
	const entry = "install_requires (set by code):path"
	const gap = "error: setup.py:2: the dependencies are set by code"
	checkManifests(t, setupPy, map[string]manifestCase{
		"directory":        {one(setupPy, code, "requirements/base.txt", "a==1\n"), entry},
		"other name":       {one(setupPy, code, "dev_requirements.txt", "a\n"), entry},
		"broken":           {one(setupPy, code, "requirements/base.txt", "a==1 b\n"), entry},
		"prose":            {one(setupPy, code, "requirements/notes.txt", "Some words about it.\n"), gap},
		"empty":            {one(setupPy, code, "requirements/base.txt", "# none\n"), gap},
		"constraints":      {one(setupPy, code, "requirements/constraints.txt", "a==1\n"), gap},
		"deeper directory": {one(setupPy, code, "requirements/x/base.txt", "a==1\n"), gap},
	})
	const project = "[project]\nname = \"app\"\ndependencies = [\"a>=1\", \"b>=1\"]\n"
	checkManifests(t, pyproject, map[string]manifestCase{
		"compiled":    {one(pyproject, project, "requirements/base.txt", "a==1.5\n"), "b"},
		"constraints": {one(pyproject, project, "requirements/constraints.txt", "a==1.5\n"), "a b"},
	})
	const cfg = "[options]\ninstall_requires = file: "
	checkManifests(t, setupCfg, map[string]manifestCase{
		// Read on its own, so not reported twice.
		"scanned": {one(setupCfg, cfg+"requirements/base.txt\n", "requirements/base.txt", "a==1\n"), ""},
		// The scan reports nothing for these names, but setuptools does
		// install what they list.
		"constraints":      {one(setupCfg, cfg+"requirements/constraints.txt\n", "requirements/constraints.txt", "a==1\n"), "a="},
		"does not look so": {one(setupCfg, cfg+"requirements/base.txt\n", "requirements/base.txt", "x y z\nq r s\na\n"), "error: requirements/base.txt:1"},
	})
}

func FuzzSharedNames(f *testing.F) {
	addSeeds(f, "requirements*.txt", "docs.txt")
	fuzzseed.AddBytes(f, "Some words.\na==1\n", "-c constraints.txt\n-r constraints.txt\na\n", "{% if x %}\na\n", "a 1.0\nb=2\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		files := map[string]string{"requirements/base.txt": string(data), "requirements/constraints.txt": string(data), "requirements.txt": string(data)}
		res, err := parseMap(t, files, "requirements/base.txt")
		if err == nil && res == nil {
			t.Fatal("no result")
		}
		if errors.Is(err, domain.ErrNotDependencyFile) == looksLikeRequirements(data) {
			t.Fatalf("err = %v for %q", err, data)
		}
		if !errors.Is(err, domain.ErrNotDependencyFile) {
			// The name makes no difference for a file that is read.
			_, usual := Adapter{}.Parse(context.Background(), mapFS(files), "requirements.txt")
			if (err == nil) != (usual == nil) && !strings.Contains(string(data), "-r") && !strings.Contains(string(data), "-c") {
				t.Fatalf("err = %v, but %v for requirements.txt", err, usual)
			}
		}
		_, _ = parseMap(t, files, "requirements/constraints.txt")
	})
}
