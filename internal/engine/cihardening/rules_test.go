// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// TestStableIdentity: a finding keeps its ID when lines move and when
// another step is added, and two places never share one by accident.
func TestStableIdentity(t *testing.T) {
	ids := func(data string) []string {
		var out []string
		for _, f := range checkOne(t, data).Findings {
			out = append(out, string(f.ID))
		}
		slices.Sort(out)
		return out
	}
	const head = "on: [issues, pull_request_target]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
	const steps = "      - name: checkout\n        uses: actions/checkout@v4\n        with: {ref: '${{ github.event.pull_request.head.sha }}'}\n" +
		"      - name: build\n        run: make\n" +
		"      - name: title\n        run: echo ${{ github.event.issue.title }} ${{ github.event.issue.body }}\n"
	before := ids(head + steps)
	if len(before) != 5 {
		t.Fatalf("findings = %v", before)
	}
	after := ids("# a comment\n\n" + head + "      - run: echo first\n" + steps)
	if !slices.Equal(before, after) {
		t.Errorf("IDs changed:\n%v\n%v", before, after)
	}
	if other := ids(strings.Replace(head, "  a:", "  b:", 1) + steps); slices.Equal(before, other) {
		t.Error("another job has the same IDs")
	}
}

// TestFindings: every finding can be explained from its evidence, and the
// input is not changed by the order of the files.
func TestFindings(t *testing.T) {
	files, _ := readProject(t, "testdata/injection")
	res := check(t, files)
	if res.Workflows != 3 || res.Actions != 1 {
		t.Errorf("counted %d workflows and %d actions", res.Workflows, res.Actions)
	}
	for _, f := range res.Findings {
		if f.Kind != domain.FindingRule || f.Risk.Model != Model || !f.Risk.EvaluatedAt.Equal(testNow) || !slices.Equal(f.Risk.Rules, []string{f.RuleID}) {
			t.Errorf("incomplete finding %+v", f)
		}
		for _, e := range f.Evidence {
			certain := e.Facts["certainty"] == CertaintyCertain
			if e.Kind != domain.EvidenceWorkflow || certain != (e.Facts["reason"] == "") || certain != (f.Risk.Level == domain.RiskHigh) {
				t.Errorf("%s: level %s with evidence %+v", f.RuleID, f.Risk.Level, e)
			}
		}
	}
	empty, err := Check(Input{Packages: []domain.Package{{Ecosystem: domain.EcosystemNPM, Name: "x", Version: "1.0.0"}}}, testNow)
	if err != nil || len(empty.Findings)+len(empty.Gaps)+empty.Workflows+empty.Actions != 0 {
		t.Errorf("a project without workflows: %+v, %v", empty, err)
	}
}

// TestConditions: which "if" keeps an outsider out, and which one only may.
func TestConditions(t *testing.T) {
	const same = "github.event.pull_request.head.repo.full_name == github.repository"
	for _, tc := range []struct{ cond, want string }{
		{"", "high"},
		{"always()", "high"},
		{"github.event_name == 'pull_request_target'", "high"},
		{"github.event_name == 'PULL_REQUEST_TARGET'", "high"}, // comparisons ignore case
		{"github.event_name != 'push'", "high"},
		{"github.repository == 'acme/app'", "high"},
		{"github.event.pull_request.head.repo.fork", "high"},
		{"github.event.action == 'opened'", "high"},
		{same + " || true", "high"},
		{"!(" + same + ")", "high"},
		{same, ""},
		{"${{ " + same + " }}", ""},
		{same + " && github.event.action == 'opened'", ""},
		{"github.event_name == 'push'", ""},
		{"github.event.pull_request.head.repo.fork == false", ""},
		{"github.event.pull_request.head.repo.owner.login == 'acme'", ""},
		{"github.event.pull_request.merged", ""},
		{"false", ""},
		// Text around an expression makes the condition true. GitHub warns
		// about it, and this program does not judge it.
		{"${{ " + same + " }} ", ""},
		{"${{ " + same + " }} && true", "medium guarded"},
		{same + " || github.actor == 'x'", "medium guarded"},
		{"github.actor == 'dependabot[bot]'", "medium guarded"},
		{"github.event.pull_request.user.login == 'x'", "medium guarded"},
		{"github.event.label.name == 'ok'", "medium guarded"},
		{"github.event.action == 'labeled'", "medium guarded"},
		{"needs.check.outputs.ok == 'true'", "medium guarded"},
		{"not valid ((", "medium guarded"},
		// Empty for this event, so the comparison proves nothing.
		{"github.event.workflow_run.head_repository.full_name != github.repository", "medium guarded"},
	} {
		for name, at := range map[string][2]string{"job": {tc.cond, ""}, "step": {"", tc.cond}} {
			quote := func(s string) string {
				if s == "" {
					return "''"
				}
				return "'" + strings.ReplaceAll(s, "'", "''") + "'"
			}
			res := checkOne(t, "on: pull_request_target\npermissions: {contents: write}\njobs:\n  a:\n    if: "+quote(at[0])+
				"\n    steps:\n      - if: "+quote(at[1])+"\n        run: echo ${{ github.event.pull_request.title }}\n")
			got := ""
			if s := summary(res, false); len(s) == 1 {
				got = strings.TrimPrefix(s[0], testFile+":8 want 005 ")
			} else if len(s) > 1 {
				t.Errorf("%s %q: %v", name, tc.cond, s)
			}
			if got != tc.want {
				t.Errorf("%s condition %q: got %q, want %q", name, tc.cond, got, tc.want)
			}
		}
	}
}

// TestNeeds: a job is skipped with the jobs it needs, unless it says that
// it runs anyway.
func TestNeeds(t *testing.T) {
	for cond, want := range map[string]int{"": 0, "success()": 0, "github.actor != 'x'": 0, "always()": 1, "${{ !cancelled() }}": 1} {
		res := checkOne(t, "on: issues\npermissions: {issues: write}\njobs:\n  a:\n    if: github.event_name == 'push'\n    steps: [{run: x}]\n"+
			"  b:\n    needs: [a, missing]\n    if: \""+cond+"\"\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n")
		if len(res.Findings) != want {
			t.Errorf("if %q: %v", cond, summary(res, false))
		}
	}
	// Jobs that need each other never run; GitHub refuses them.
	checkOne(t, "on: issues\njobs:\n  a: {needs: b, steps: [{run: x}]}\n  b: {needs: a, steps: [{run: x}]}\n")
}

// TestAccess: what makes a job worth attacking.
func TestAccess(t *testing.T) {
	for extra, want := range map[string]string{
		"permissions: {contents: read}":                                          "medium",
		"permissions: read-all":                                                  "medium",
		"permissions: {}":                                                        "medium",
		"permissions: {contents: write}":                                         "high",
		"permissions: {contents: read}\nenv: {T: '${{ secrets.T }}'}":            "high",
		"permissions: {contents: read}\nenv: {T: '${{ secrets.GITHUB_TOKEN }}'}": "medium",
		"permissions: {contents: read}\nenv: {T: '${{ toJSON(secrets) }}'}":      "high",
		"permissions: {contents: read}\nenv: {T: 'secrets.T'}":                   "medium",
	} {
		res := checkOne(t, "on: issues\n"+extra+"\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n")
		if len(res.Findings) != 1 || res.Findings[0].Risk.Level.String() != want {
			t.Errorf("%q: %v, want %s", extra, summary(res, false), want)
		}
	}
}

func TestExecutes(t *testing.T) {
	trusted := map[string]bool{"tools": true, "pr/vendor": true}
	for _, tc := range []struct {
		script, dir, pull string
		want              bool
	}{
		{"make", ".", ".", true},
		{"npm ci", ".", ".", true},
		{"npm install --no-audit", ".", ".", true},
		{"sudo FOO=1 make all", ".", ".", true},
		{"echo hi && npm test", ".", ".", true},
		{"if ./check.sh; then echo; fi", ".", ".", true},
		{"python setup.py build", ".", ".", true},
		{"python -m pytest", ".", ".", true},
		{"pip install -r requirements.txt", ".", ".", true},
		{"pip install -e .", ".", ".", true},
		{"go test ./...", ".", ".", true},
		{"npm \\\n  ci", ".", ".", true},
		{"cd pr\nmake", ".", "pr", true},
		{"make", "pr", "pr", true},
		{"bash pr/run.sh", ".", "pr", true},
		{"yarn", ".", ".", true},

		{"", ".", ".", false},
		{"# make", ".", ".", false},
		{"echo make", ".", ".", false},
		{"make --version", ".", ".", false},
		{"npm ci --ignore-scripts", ".", ".", false},
		{"npm install -g tool", ".", ".", false},
		{"npm view x", ".", ".", false},
		{"pip install tool", ".", ".", false},
		{"go vet ./...", ".", ".", false},
		{"python -c 'print()'", ".", ".", false},
		{"/usr/bin/tool", ".", ".", false},
		{"$TOOL/run.sh", ".", ".", false},
		{"make", ".", "pr", false},
		{"./run.sh", ".", "pr", false},
		{"cd /tmp && make", ".", ".", false},
		{"cd \"$DIR\" && make", ".", ".", false},
		{"cd ..; make", "pr", "pr", false},
		{"cd tools && make", ".", ".", false},
		{"tools/run.sh", ".", ".", false},
		{"pr/vendor/run.sh", ".", "pr", false},
		{"grep -r x . | cat", ".", ".", false},
	} {
		if got := executes(tc.script, tc.dir, tc.pull, trusted); got != tc.want {
			t.Errorf("executes(%q) in %s with the checkout in %s = %v", tc.script, tc.dir, tc.pull, got)
		}
	}
}

func TestExpressions(t *testing.T) {
	for in, want := range map[string]string{
		"github.event.issue.title":                 "github.event.issue.title",
		"GitHub.Event['Issue'].TITLE":              "github.event.issue.title",
		"github.event.commits[0].message":          "github.event.commits.*.message",
		"github.event.commits.*.message":           "github.event.commits.*.message",
		"github.event[inputs.x]":                   "github.event.?",
		"a.b == c.d":                               "",
		"!a.b":                                     "",
		strings.Repeat("!", 1<<16) + "a.b":         "",
		"contains(a.b, 'x')":                       "",
		"a.b && c.d":                               "c.d",
		"a.b || c.d":                               "a.b c.d",
		"false && a.b || c.d":                      "c.d",
		"join(a.b, ',')":                           "a.b",
		"format('{0} {1}', a.b, toJSON(c.d))":      "a.b c.d",
		"(a.b)":                                    "a.b",
		"1.5e3":                                    "",
		"'it''s ${{ not }} an expression'":         "",
		"github.event_name == 'issues' && a.b":     "a.b",
		"github.event_name == 'push' && a.b || ''": "",
	} {
		e, err := parseExpr(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		var got []string
		for _, f := range (scope{event: "issues"}).flows(e) {
			if f.path != nil {
				got = append(got, refText(f.path))
			}
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%q: flows %q, want %q", in, s, want)
		}
	}
	for _, in := range []string{
		"", "a.", "a b", "'open", "\"double\"", "f(", "f(a,)", "a ==", "(a", "a[", "a[0", "&& a", "a = b",
		strings.Repeat("(", maxExprDepth+1) + "a" + strings.Repeat(")", maxExprDepth+1),
	} {
		if e, err := parseExpr(in); err == nil {
			t.Errorf("%.40q parses to %+v", in, e)
		}
	}
}

// TestEnvChain: an env value that names itself ends.
func TestEnvChain(t *testing.T) {
	res := checkOne(t, "on: issues\npermissions: {issues: write}\nenv: {A: '${{ github.event.issue.title }}', X: '${{ env.X }}'}\njobs:\n  a:\n"+
		"    env: {B: '${{ env.A }}'}\n    steps:\n      - env: {C: '${{ env.B }}'}\n        run: echo ${{ env.C }}\n      - run: echo ${{ env.X }}\n")
	want := []string{testFile + ":10 gap 005 value_not_followed", testFile + ":9 want 005 high"}
	if got := summary(res, false); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestSharedSteps: steps repeated through aliases are judged per job, and
// quickly.
func TestSharedSteps(t *testing.T) {
	var b strings.Builder
	b.WriteString("on: issues\npermissions: {}\njobs:\n  first:\n    steps: &s\n")
	for range 100 {
		b.WriteString("      - run: echo ${{ github.event.issue.title }}\n")
	}
	for i := range 100 {
		b.WriteString("  j" + strings.Repeat("x", i) + ": {steps: *s}\n")
	}
	res := checkOne(t, b.String())
	if len(res.Findings) != 101 {
		t.Errorf("%d findings", len(res.Findings))
	}
}

// TestAdvisories: an action is listed when its advisories are not compared,
// and otherwise only when they could not be decided. It is never a finding.
func TestAdvisories(t *testing.T) {
	in := input(t, map[string]string{testFile: "on: push\npermissions: {}\njobs:\n  a:\n    steps:\n      - uses: a/b@" + testSHA + "\n      - uses: a/c@" + testSHA + "\n"})
	in.Undecided = []domain.Location{{Path: testFile, Line: 6}}
	in.Compared = true
	res, err := Check(in, testNow)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{testFile + ":6 gap 001 impostor_commit", testFile + ":6 gap 002 advisory_version_not_known", testFile + ":7 gap 001 impostor_commit"}
	if got := summary(res, true); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestCredentials: a URL with a credential in a name or a command does not
// reach a finding.
func TestCredentials(t *testing.T) {
	const url = "https://user:S3CR;ET@example.invalid/x"
	res := checkOne(t, "on: pull_request_target\njobs:\n  a:\n    steps:\n      - name: get https://user:S3CRET@example.invalid/x\n        run: |\n"+
		"          git pull "+url+" pull/1/head\n          echo ${{ github.head_ref }}\n      - name: https://S3CRET@example.invalid\n        run: make\n")
	if len(res.Findings) < 3 {
		t.Fatalf("findings = %v", summary(res, false))
	}
	for _, f := range res.Findings {
		if s := fmt.Sprintf("%+v", f); strings.Contains(s, "S3CR") {
			t.Errorf("credential in %s", s)
		}
		for _, e := range f.Evidence {
			for k, v := range e.Facts {
				if strings.Contains(v, "S3CR") {
					t.Errorf("credential in %s: %s", k, v)
				}
			}
		}
	}
}
