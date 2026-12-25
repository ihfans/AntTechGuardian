// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// A project whose only dependency file has one of these names must not look
// as if it had no dependencies.
func TestScanPythonFiles(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-j8r2-6x86-q33q"))
	const pin = "requests==2.30.0\n"
	const pixi = "version: 6\npackages:\n- pypi: https://files.pythonhosted.org/requests-2.30.0-py3-none-any.whl\n  name: requests\n  version: 2.30.0\n  sha256: 10e94cc4f3121ee6da529d358cdaeaff2f1c409cd377dbc72b825852f2f7e294\n"
	for _, tt := range []struct {
		file, content string
		found         bool // the vulnerable version, else an unresolved entry
	}{
		{"requirements.in", pin, true},
		{"requirements.in", "requests\n", false},
		{"requirements/prod.in", pin, true},
		{"deps/prod.txt", pin, true},
		{"deps/prod.txt", "requests\n", false},
		{"install/prod.txt", "requests>=2\n", false},
		{"requirements.lock", pin, true},
		{"requirements-dev.lock", pin, true},
		{"hatch.toml", "[envs.x]\ndependencies = [\"requests==2.30.0\"]\n", true},
		{"uv.toml", "[extra-build-dependencies]\nx = [\"requests==2.30.0\"]\n", true},
		{"pixi.toml", "[pypi-dependencies]\nrequests = \"==2.30.0\"\n", true},
		{"pixi.toml", "[dependencies]\nrequests = \"==2.30.0\"\n", false}, // of conda
		{"pixi.lock", pixi, true},
		{"tox.ini", "[testenv]\ndeps =\n  requests==2.30.0\n", true},
		{"tox.toml", "[env_run_base]\ndeps = [\"requests==2.30.0\"]\n", true},
		{"noxfile.py", "session.install('requests==2.30.0')\n", false},
	} {
		dir := temprepo.New(t, map[string]string{tt.file: tt.content}, temprepo.Options{})
		r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
		rep := decodeScan(t, r)
		if r.code != domain.ExitOK || len(rep.Coverage.Files) != 1 { // the finding is a warning
			t.Errorf("%s: exit %d, coverage %+v\n%s", tt.file, r.code, rep.Coverage, r.stderr)
		}
		if tt.found && len(rep.Findings) != 1 || !tt.found && (len(rep.Findings) != 0 || len(rep.Unresolved) != 1) {
			t.Errorf("%s %q: findings %+v, unresolved %+v", tt.file, tt.content, rep.Findings, rep.Unresolved)
		}
	}
	// One that cannot be read is a gap, and ordinary texts are not mentioned.
	dir := temprepo.New(t, map[string]string{"deps/prod.txt": pin + "requests == = 1\n"}, temprepo.Options{})
	if r := scanIn(t, dir, "scan", "--db-path", db); r.code != domain.ExitIncomplete {
		t.Errorf("broken file: exit %d", r.code)
	}
	dir = temprepo.New(t, map[string]string{
		"docs/intro.txt": "Install it with pip install requests==2.30.0 and start it.\n", "public/robots.txt": "User-agent: *\nDisallow: /\n",
		"words.txt": "alpha\nbeta\n", "config.in": "@PREFIX@\n", "MANIFEST.in": "include *.txt\n",
	}, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	if rep := decodeScan(t, r); r.code != domain.ExitOK || len(rep.Skipped) != 0 || len(rep.Coverage.Files) != 0 || len(rep.Unresolved) != 0 {
		t.Errorf("ordinary texts: exit %d, skipped %+v, coverage %+v, unresolved %+v", r.code, rep.Skipped, rep.Coverage, rep.Unresolved)
	}
}
