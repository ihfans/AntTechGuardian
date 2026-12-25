// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func parseFile(t *testing.T, name, data string) (*domain.ParseResult, error) {
	t.Helper()
	return Adapter{}.Parse(t.Context(), fstest.MapFS{name: {Data: []byte(data)}}, name)
}

const workflowFile = ".github/workflows/ci.yml"

func TestHandles(t *testing.T) {
	for p, want := range map[string]bool{
		".github/workflows/ci.yml": true, "sub/.github/workflows/ci.yaml": true, "action.yml": true, "a/b/action.yaml": true,
		".github/workflows/action.yml": true,
		".github/workflows/x/ci.yml":   false, "ci.yml": false, ".github/dependabot.yml": false, "Dockerfile": false,
	} {
		if got := (Adapter{}).Handles(p); got != want {
			t.Errorf("Handles(%q) = %v, want %v", p, got, want)
		}
	}
	if !isWorkflow(".github/workflows/action.yml") || isWorkflow("action.yml") || isWorkflow("x.github/workflows/action.yml") {
		t.Error("isWorkflow confuses workflows and actions")
	}
}

// TestNothingToRun: files that run nothing are read completely and have no
// packages.
func TestNothingToRun(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{workflowFile, ""},
		{workflowFile, "# uses: a/b@v1\n"},
		{workflowFile, "on: push\n"},
		{workflowFile, "\ufeffon: push\njobs:\n"},
		{workflowFile, "jobs: {a: , b: {steps: }, c: {steps: [null, {run: x}]}}\n---\n"},
		{"action.yml", ""},
		{"action.yml", "name: another tool's file\nsteps: [a]\n"},
		{workflowFile, "jobs: {a: {container: , services: }, b: {container: '', services: {x: , y: '', z: {image: ''}}}}\n"},
		{"action.yml", "inputs: {uses: {default: a/b@v1}}\nruns: {using: node24, main: x.js}\n"},
	} {
		res, err := parseFile(t, tc.name, tc.data)
		if err != nil || res.Graph.Len() != 0 || len(res.Requirements) != 0 {
			t.Errorf("%s %q: %v, %+v", tc.name, tc.data, err, res)
		}
	}
}

// TestFailClosed: whatever cannot be interpreted with certainty is an
// error, never an incomplete result.
func TestFailClosed(t *testing.T) {
	step := func(s string) string { return "jobs:\n  a:\n    steps:\n      - " + s + "\n" }
	for _, tc := range []struct{ name, data, want string }{
		{workflowFile, step("uses: a/b"), "line 4: "},
		{workflowFile, step("uses:"), "uses must be a string"},
		{workflowFile, step("uses: [a/b@v1]"), "uses must be a string"},
		{workflowFile, step("uses: ''"), "uses is empty"},
		{workflowFile, step("Uses: a/b@v1"), `must be written "uses"`},
		{workflowFile, step("uses: docker://"), "empty image reference"},
		{workflowFile, step("uses: docker://Up/Case"), "docker://Up/Case"},
		{workflowFile, step("a/b@v1"), "a step must be a mapping"},
		{workflowFile, step("group: [{uses: a/b@v1}]"), `unknown key "group"`},
		{workflowFile, step("uses: !x a/b@v1"), "not allowed"},
		{workflowFile, "jobs: {a: {steps: {uses: a/b@v1}}}", "steps must be a list"},
		{workflowFile, "jobs: [a]", "jobs must be a mapping"},
		{workflowFile, "jobs: {a: x}", `job "a" must be a mapping`},
		{workflowFile, "Jobs: {a: {steps: [{uses: a/b@v1}]}}", `unknown key "Jobs"`},
		{workflowFile, "x-steps: &s [{uses: a/b@v1}]\njobs: {a: {steps: *s}}", `unknown key "x-steps"`},
		{workflowFile, "env: {x: &s [{uses: a/b@v1}]}\nextra: *s", `unknown key "extra"`},
		{workflowFile, "jobs: {a: {uses: a/b@v1}}", "does not name a workflow file"},
		{workflowFile, "jobs: {a: {uses: a/b/x.yml@v1}}", "does not name a workflow file"},
		{workflowFile, "jobs: {a: {uses: docker://alpine}}", "does not name a workflow file"},
		{workflowFile, "jobs: {a: {uses: ./x.yml}}", "does not name a workflow file"},
		{workflowFile, step("run: [make]"), "run must be a string"},
		{workflowFile, step("{run: make, if: [x]}"), "if must be a string"},
		{workflowFile, "jobs: {a: {if: [x], steps: []}}", "if must be a string"},
		{workflowFile, "jobs: {a: {needs: {b: c}, steps: []}}", "needs must be a name or a list of names"},
		{workflowFile, "jobs: {a: {needs: [[b]], steps: []}}", "needs must be a list of names"},
		{workflowFile, "jobs: {a: {permissions: write, steps: []}}", `not "write"`},
		{workflowFile, "permissions: [contents]", "permissions must be"},
		{workflowFile, "permissions: {contents: [read]}", "a permission must be a string"},
		{workflowFile, "on: [[push]]", "on must be a list of names"},
		{workflowFile, "on: {push: {types: {a: b}}}", "types must be a name or a list of names"},
		{workflowFile, "on: {workflow_run: {workflows: [[a]]}}", "workflows must be a list of names"},
		{workflowFile, "on: push\n---\njobs: {}", "more than one YAML document"},
		{workflowFile, "- a", "a workflow must be a mapping"},
		{workflowFile, "a: *missing", "invalid YAML"},
		{workflowFile, "j\x00obs: 1", "NUL"},
		{workflowFile, "{? [a] : b}", "plain values"},
		{workflowFile, "a: " + strings.Repeat("[", 100) + strings.Repeat("]", 100), "nested deeper"},
		{"action.yml", "runs: [a]", "runs must be a mapping"},
		{"action.yml", "Runs: {steps: [{uses: a/b@v1}]}", `must be written "runs"`},
		{"action.yml", "steps: [{uses: a/b@v1}]", `unknown key "steps"`},
		{"action.yml", "runs: {using: composite, more: [{uses: a/b@v1}]}", `unknown key "more"`},
		{"action.yml", "- a", "an action must be a mapping"},
	} {
		res, err := parseFile(t, tc.name, tc.data)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %q: err = %v (result %+v), want %q", tc.name, tc.data, err, res, tc.want)
		}
	}
	big := fstest.MapFS{workflowFile: {Data: make([]byte, maxFileSize+1)}}
	if _, err := (Adapter{}).Parse(t.Context(), big, workflowFile); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("large file: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (Adapter{}).Parse(ctx, big, workflowFile); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// TestAliasBombs: files whose aliases expand to a huge number of steps, or
// contain themselves, fail quickly.
func TestAliasBombs(t *testing.T) {
	var nested strings.Builder
	nested.WriteString("jobs:\n  a0:\n    steps: &s0 [{uses: a/b@v1}]\n")
	for i := 1; i <= 8; i++ {
		ref := fmt.Sprintf("{parallel: *s%d}", i-1)
		fmt.Fprintf(&nested, "  a%d:\n    steps: &s%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(ref+", ", 20), ", "))
	}
	var values strings.Builder
	values.WriteString("a0: &v0 [x]\n")
	for i := 1; i < 60; i++ {
		fmt.Fprintf(&values, "a%d: &v%d [*v%d, *v%d, *v%d]\n", i, i, i-1, i-1, i-1)
	}
	for name, tc := range map[string]struct {
		data    string
		wantErr string
	}{
		"steps":     {nested.String(), "more than 16384 jobs and steps"},
		"recursive": {"jobs: {a: {steps: &s [{parallel: *s}]}}", "nested deeper"},
		"values":    {values.String() + "jobs: {}\n", ""},
	} {
		start := time.Now()
		_, err := parseFile(t, workflowFile, tc.data)
		if (err == nil) != (tc.wantErr == "") || err != nil && !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.wantErr)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
}

// TestLocalReferences: a reference to the repository itself is first-party
// when its target was scanned, and reported when it is not there.
func TestLocalReferences(t *testing.T) {
	files := fstest.MapFS{
		"sub/.github/workflows/ci.yml":    {},
		"sub/.github/workflows/other.yml": {},
		"sub/tools/a/action.yaml":         {},
		"sub/tools/d/Dockerfile":          {},
		"sub/tools/empty/x.txt":           {},
		"sub/tools/b/action.yml":          {},
		"root/action.yml":                 {},
	}
	for _, tc := range []struct {
		file, uses string
		job, want  bool
	}{
		{"sub/.github/workflows/ci.yml", "./tools/a", false, true},
		{"sub/.github/workflows/ci.yml", "$/tools/a", false, true},
		{"sub/.github/workflows/ci.yml", "./tools/x/../a/", false, true},
		{"sub/.github/workflows/ci.yml", "./tools/d", false, true},
		{"sub/.github/workflows/ci.yml", "./tools/empty", false, false},
		{"sub/.github/workflows/ci.yml", "./", false, false},
		{"sub/.github/workflows/ci.yml", "./../root", false, false},
		{"sub/.github/workflows/ci.yml", "./root", false, false}, // the repository is sub
		{"sub/.github/workflows/ci.yml", "./.github/workflows/other.yml", true, true},
		{"sub/.github/workflows/ci.yml", "./.github/workflows/none.yml", true, false},
		{"sub/tools/b/action.yml", "./tools/a", false, true},
		{"sub/tools/b/action.yml", "./root", false, true},
		{"sub/tools/b/action.yml", "./none", false, false},
	} {
		ref, err := parseReference(tc.uses)
		if err != nil {
			t.Fatal(err)
		}
		if got := localExists(files, tc.file, use{ref: ref, job: tc.job}); got != tc.want {
			t.Errorf("%s in %s: exists = %v, want %v", tc.uses, tc.file, got, tc.want)
		}
	}
}
