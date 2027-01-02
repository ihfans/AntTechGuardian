// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
)

func TestInstalls(t *testing.T) {
	const job = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n"
	const action = "runs:\n  using: composite\n  steps:\n"
	for name, tt := range map[string]struct {
		path, text string
		files      []string
		want       string
	}{
		"one line": {text: job + "      - run: pip install -r ci/tools.lst", files: []string{"ci/tools.lst"}, want: "ci/tools.lst:6"},
		"line of a script": {
			text:  job + "      - run: |\n          cd ci\n          pip install \\\n            -r tools.lst",
			files: []string{"ci/tools.lst"}, want: "ci/tools.lst:9",
		},
		"Windows": {text: job + "      - run: pip install -r ci\\tools.lst", files: []string{"ci/tools.lst"}, want: "ci/tools.lst:6"},
		"working directory": {
			text:  job + "      - run: pip install -r ../x.lst\n        working-directory: ci",
			files: []string{"x.lst"}, want: "x.lst:6",
		},
		"default directory": {
			text:  "defaults: {run: {working-directory: ./ci}}\n" + job + "      - run: pip install -r x.lst",
			files: []string{"ci/x.lst"}, want: "ci/x.lst:7",
		},
		"variables": {
			text: "env: {D: ci}\n" + job + "      - run: pip install -r $D/x.lst -r ${{ env.D }}/y.lst -r ${{ github.workspace }}/$F -r $GITHUB_WORKSPACE/v.lst\n" +
				"        env: {F: \"${{ env.D }}/z.lst\"}",
			files: []string{"ci/x.lst", "ci/y.lst", "ci/z.lst", "v.lst"}, want: "ci/x.lst:7; ci/y.lst:7; ci/z.lst:7; v.lst:7",
		},
		"below another directory": {
			path: "sub/.github/workflows/w.yml", text: job + "      - run: pip install -r x.lst",
			files: []string{"x.lst", "sub/x.lst"}, want: "sub/x.lst:6",
		},
		"checkout with a path": {
			text:  job + "      - uses: actions/checkout@v4\n        with: {path: src}\n      - run: pip install -r src/x.lst",
			files: []string{"x.lst"}, want: "x.lst:8",
		},
		"other repository": {
			text:  job + "      - uses: actions/checkout@v4\n        with: {repository: example/other, path: other}\n      - run: pip install -r other/x.lst",
			files: []string{"other/x.lst", "x.lst"}, want: "-r other/x.lst (not among the scanned files)",
		},
		"action": {
			path: ".github/actions/a/action.yml", text: action + "    - {shell: sh, run: 'pip install -r ${{ github.action_path }}/x.lst -r $GITHUB_ACTION_PATH/y.lst -r z.lst'}",
			files: []string{".github/actions/a/x.lst", ".github/actions/a/y.lst", "z.lst"},
			want:  ".github/actions/a/x.lst:4; .github/actions/a/y.lst:4; z.lst:4",
		},
		"sync": {
			text:  job + "      - run: |\n          uv pip sync a.lst ${{ matrix.f }}\n          pip-sync ci/b.lst\n          cd ci\n          pip-sync",
			files: []string{"a.lst", "ci/b.lst"},
			want:  "a.lst:7; ci/b.lst:8; uv pip sync ${{ matrix.f }} (path not known); pip-sync requirements.txt (not among the scanned files)",
		},
		"constraints": {
			text:  job + "      - run: pip install -r a.lst -c ci/c.lst -c ${{ matrix.c }} -c gone.lst\n      - run: pip install -c only.lst x",
			files: []string{"a.lst", "ci/c.lst", "only.lst"}, want: "c:ci/c.lst:6; a.lst:6 < ci/c.lst; c:only.lst:7",
		},
		"sync in an action": {
			path: "a/action.yml", text: action + "    - {shell: sh, run: 'uv pip sync -c $GITHUB_ACTION_PATH/c.lst ${{ github.action_path }}/x.lst'}",
			files: []string{"a/x.lst", "a/c.lst"}, want: "c:a/c.lst:4; a/x.lst:4 < a/c.lst",
		},
		"not known": {text: job + "      - run: pip install -r reqs/${{ matrix.os }}.lst", want: "-r reqs/${{ matrix.os }}.lst (path not known)"},
		"missing":   {text: job + "      - run: pip install -r x.lst\n      - run: pip install -r x.lst", want: "-r x.lst (not among the scanned files)"},
		"outside": {
			text: job + "      - run: pip install -r ../x.lst -r /tmp/y.lst", files: []string{"x.lst", "tmp/y.lst", "y.lst"},
			want: "-r ../x.lst (not among the scanned files); -r /tmp/y.lst (not among the scanned files)",
		},
		"a directory": {text: job + "      - run: pip install -r ci", files: []string{"ci/x"}, want: "-r ci (not among the scanned files)"},
	} {
		if tt.path == "" {
			tt.path = ".github/workflows/w.yml"
		}
		fsys := fstest.MapFS{tt.path: {Data: []byte(tt.text + "\n")}}
		for _, f := range tt.files {
			fsys[f] = &fstest.MapFile{Data: []byte("x==1\n")}
		}
		res, err := Adapter{}.Parse(context.Background(), fsys, tt.path)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []string
		for _, r := range res.Includes {
			s := fmt.Sprintf("%s:%d", r.Path, r.Location.Line)
			if r.Constraint {
				s = "c:" + s
			}
			got = append(got, strings.Join(append([]string{s}, r.Constraints...), " < "))
		}
		for _, r := range res.Requirements {
			got = append(got, r.Source)
		}
		if s := strings.Join(got, "; "); s != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", name, s, tt.want)
		}
	}
}
