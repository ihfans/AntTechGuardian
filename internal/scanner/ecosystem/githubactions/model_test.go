// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

func readFile(t *testing.T, name, data string) (*File, error) {
	t.Helper()
	return Read(t.Context(), fstest.MapFS{name: {Data: []byte(data)}}, name)
}

func TestReadWorkflow(t *testing.T) {
	f, err := readFile(t, workflowFile, `name: CI
on:
  pull_request_target: { types: labeled }
  workflow_run:
    workflows: [Build, Test]
permissions: read-all
env: { A: "1" }
defaults: { run: { working-directory: src } }
jobs:
  build:
    if: github.actor == 'x'
    needs: first
    environment: prod
    permissions:
      contents: write
    steps:
      - name: run
        id: r
        if: always()
        working-directory: sub
        continue-on-error: true
        env: { B: "2" }
        run: |
          one
          two
      - uses: a/b@v1
        with: { ref: main }
      - parallel:
          - run: three
  call:
    uses: ./.github/workflows/x.yml
    continue-on-error: ${{ inputs.x }}
    with: { y: z }
    secrets: { T: "${{ secrets.T }}" }
`)
	if err != nil {
		t.Fatal(err)
	}
	if f.Path != workflowFile || !f.Workflow || f.Name != "CI" || f.Permissions.All != "read-all" || f.Permissions.Line != 6 ||
		f.Env["A"].Text != "1" || f.WorkingDirectory != "src" || len(f.Jobs) != 2 {
		t.Errorf("file = %+v", f)
	}
	if want := []Trigger{{Event: "pull_request_target", Types: []string{"labeled"}}, {Event: "workflow_run", Workflows: []string{"Build", "Test"}}}; !reflect.DeepEqual(f.Triggers, want) {
		t.Errorf("triggers = %+v", f.Triggers)
	}
	j := f.Jobs[0]
	if j.ID != "build" || j.Line != 10 || j.If.Text != "github.actor == 'x'" || !reflect.DeepEqual(j.Needs, []string{"first"}) ||
		!j.Environment || j.Permissions.Scopes["contents"] != "write" || len(j.Steps) != 4 { // "parallel" is a step itself
		t.Fatalf("job = %+v", j)
	}
	s := j.Steps[0]
	if s.ID != "r" || s.Name != "run" || s.If.Text != "always()" || s.WorkingDirectory != "sub" || s.ContinueOnError.Text != "true" || s.Env["B"].Text != "2" || s.Run.Text != "one\ntwo\n" {
		t.Errorf("step = %+v", s)
	}
	if a, b := s.Run.LineAt(0), s.Run.LineAt(strings.Index(s.Run.Text, "two")); a != 24 || b != 25 {
		t.Errorf("lines of the script: %d, %d", a, b)
	}
	if u := j.Steps[1]; u.Uses.Text != "a/b@v1" || u.With["ref"].Text != "main" || j.Steps[3].Run.Text != "three" {
		t.Errorf("steps = %+v, %+v", u, j.Steps[3])
	}
	if c := f.Jobs[1]; c.Uses.Text != "./.github/workflows/x.yml" || c.With["y"].Text != "z" || c.ContinueOnError.Text != "${{ inputs.x }}" || j.ContinueOnError.Text != "" || !strings.Contains(strings.Join(c.Strings, " "), "secrets.T") {
		t.Errorf("calling job = %+v", c)
	}
}

func TestReadOther(t *testing.T) {
	f, err := readFile(t, "action.yml", "runs:\n  using: composite\n  steps:\n    - run: >-\n        one\n        two\n")
	if err != nil || f.Workflow || len(f.Jobs) != 1 || f.Jobs[0].ID != "" || f.Jobs[0].Steps[0].Run.LineAt(4) != 4 {
		t.Errorf("action: %+v, %v", f, err)
	}
	for on, want := range map[string]int{"push": 1, "[push, issues]": 2, "{push: , issues: {types: [opened]}}": 2, "": 0} {
		f, err := readFile(t, workflowFile, "on: "+on+"\npermissions:\n")
		if err != nil || len(f.Triggers) != want || f.Permissions != nil {
			t.Errorf("on %q: %+v, %v", on, f, err)
		}
	}
	for _, p := range []string{"~", "null", "''"} {
		if f, err := readFile(t, workflowFile, "permissions: "+p); err == nil && f.Permissions != nil {
			t.Errorf("permissions %s: %+v", p, f.Permissions)
		}
	}
	if _, err := Read(t.Context(), fstest.MapFS{}, workflowFile); err == nil {
		t.Error("a missing file is read")
	}
	if _, err := Read(t.Context(), fstest.MapFS{workflowFile: {Data: make([]byte, maxFileSize+1)}}, workflowFile); err == nil {
		t.Error("a file over the limit is read")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Read(ctx, fstest.MapFS{workflowFile: {}}, workflowFile); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// TestRepeatedText: aliases cannot repeat a long text without a limit.
func TestRepeatedText(t *testing.T) {
	var b strings.Builder
	fmt.Fprintf(&b, "jobs:\n  a:\n    steps: &s [{run: %s}]\n", strings.Repeat("x", 1<<20))
	for i := range 100 {
		fmt.Fprintf(&b, "  b%d: {steps: *s}\n", i)
	}
	if _, err := readFile(t, workflowFile, b.String()); err == nil || !strings.Contains(err.Error(), "MiB of text") {
		t.Errorf("err = %v", err)
	}
}
