// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

func TestCommands(t *testing.T) {
	for script, want := range map[string]string{
		"":                                  "",
		"a b;c && d|e":                      "a b/c/d/e",
		"a \"b c\" 'd  e' f\\ g":            "a b c,d  e,f g",
		"a \\\n  b":                         "a b",
		"a # b\nc#d":                        "a/c#d",
		"echo '# x' ; b":                    "echo # x/b",
		"a ${{ x || 'y;z' }} b":             "a ${{ x || 'y;z' }},b",
		"a \"${{ b && c }}/d\"":             "a ${{ b && c }}/d",
		"x=$(git a) b":                      "x=$/git a/b",
		"cat <<EOF >f\ngit x\nEOF\nb":       "cat >f/b",
		"cat <<-'A' <<B\nx\n  A\ny\nB\nc":   "cat/c",
		"cat <<EOF\nnever ends":             "cat",
		"cat <<< text; b":                   "cat <<<,text/b",
		"a 'not closed":                     "a not closed",
		"a ${{ not closed":                  "a ${{,not,closed",
		"a\r\nb \"c\"\r\n":                  "a/b c",
		"a || b":                            "a/?b",
		"a || b; c":                         "a/?b/c",
		"if a; then\n  b\nelse c\nfi\nd":    "?if a/?then/?b/?else c/fi/d",
		"for x in a b; do c; done; done; d": "?for x,in,a,b/?do c/done/done/d",
	} {
		var got []string
		for _, c := range commands(script) {
			s := strings.TrimSpace(c.words[0] + " " + strings.Join(c.words[1:], ","))
			if c.maybe {
				s = "?" + s
			}
			got = append(got, s)
		}
		if s := strings.Join(got, "/"); s != want {
			t.Errorf("commands(%q) = %q, want %q", script, s, want)
		}
	}
}

// TestGitNames: which names stand for a fetched pull request afterwards.
func TestGitNames(t *testing.T) {
	const fork = "git remote add fork ${{ github.event.pull_request.head.repo.html_url }}\n"
	for _, tc := range []struct {
		script string
		want   bool
	}{
		{"git fetch origin pull/1/head\ngit checkout FETCH_HEAD~0", true},
		{"git fetch origin pull/1/head\ngit checkout 'FETCH_HEAD^{commit}'", true},
		{"git fetch origin pull/1/head:refs/heads/a/b\ngit checkout heads/a/b", true},
		{"git fetch origin pull/1/head:remotes/o/x\ngit checkout refs/remotes/o/x", true},
		{"git fetch origin pull/1/head:x\ngit tag t x\ngit checkout t", true},
		{"git fetch origin pull/1/head:x\ngit checkout -b y x\ngit fetch\ngit reset --hard y", true},
		{"git fetch origin pull/1/head:x\ngit merge main x", true},
		{"git fetch origin --depth 1 pull/1/head\ngit checkout FETCH_HEAD", true},
		{"git fetch origin \"$SHA\"\ngit checkout \"${SHA}\"", true},
		{"if git fetch origin pull/1/head; then git checkout FETCH_HEAD; fi", true},
		{"(cd sub; git fetch origin pull/1/head)\ngit checkout FETCH_HEAD", true},
		{"cd \"$GITHUB_WORKSPACE/sub\"\ngit fetch origin pull/1/head\ngit -C .. checkout FETCH_HEAD", true},
		{fork + "git checkout --track fork/x", true},
		{fork + "git pull fork x", true},
		{fork + "git fetch fork\ngit checkout ${{ github.head_ref }}", true},
		{"git fetch ${{ github.event.pull_request.head.repo.clone_url }} x:y\ngit switch y", true},

		{"git fetch origin pull/1/head:x\ngit checkout -b x2\ngit checkout x2", false},
		{"git fetch origin pull/1/head:x\ngit branch -f x main\ngit checkout x", false},
		{"git fetch origin pull/1/head:x\ngit checkout -B x main\ngit checkout x", false},
		{"git fetch origin pull/1/head:x\ngit checkout -- x", false},
		{"git fetch origin pull/1/head:x\ngit reset --hard", false},
		{"git fetch origin pull/1/head:refs/remotes/origin/x\ngit merge x", false},
		{"git fetch origin pull/1/head:x\ngit merge -m x main", false},
		{"git fetch origin 'refs/pull/${{ github.event.workflow_run.pull_requests[0].number }}/head'\ngit checkout FETCH_HEAD", false},
		{"git fetch origin main:x\ngit checkout x", false},
		{"cd \"$SOMEWHERE\"\ngit fetch origin pull/1/head\ngit checkout FETCH_HEAD", false},
		{"cd ../other\ngit fetch origin pull/1/head\ngit checkout FETCH_HEAD", false},
		{"git init tmp\ngit -C tmp fetch origin pull/1/head\ngit checkout FETCH_HEAD", false},
		{fork + "git remote set-url fork https://github.com/acme/app\ngit fetch fork\ngit checkout fork/x", false},
		{fork + "git checkout main", false},
		{"git", false},
		{"git -C", false},
		{"git checkout", false},
	} {
		sc := scope{event: "pull_request_target", envs: []map[string]githubactions.Value{{"SHA": {Text: "${{ github.event.pull_request.head.sha }}"}}}}
		// One command for each step gives the same result as one script.
		steps := newGitState()
		found := false
		for line := range strings.SplitSeq(tc.script, "\n") {
			if strings.Contains(tc.script, "cd ") {
				line = tc.script
			}
			found = found || steps.follow(sc, &githubactions.Step{Run: githubactions.Value{Text: line}}, ".", true) != nil
		}
		one := newGitState().follow(sc, &githubactions.Step{Run: githubactions.Value{Text: tc.script}}, ".", true) != nil
		if found != tc.want || one != tc.want {
			t.Errorf("%q: found in steps %v, in one script %v, want %v", tc.script, found, one, tc.want)
		}
	}
}

// FuzzCommands: no script can panic the reader or make it lose its place,
// and following git commands ends whatever they say.
func FuzzCommands(f *testing.F) {
	for _, s := range []string{
		"git fetch origin pull/1/head:x && git checkout x", "cat <<'E' | git -C a/b fetch\nE\n", "a \"${{ b }}\" '\\' \\\n#c\r\n",
		"git remote add f ${{ github.event.pull_request.head.repo.full_name }}; git switch f/$X", "cd ..; cd $GITHUB_WORKSPACE/x || git fetch -o", "if ${{", "git config remote.o.fetch +refs/pull/*/head:*",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		last := 0
		for _, c := range commands(s) {
			if len(c.words) == 0 || c.start < last || c.end < c.start || c.end > len(s) {
				t.Fatalf("command %+v after offset %d of %d", c, last, len(s))
			}
			last = c.end
		}
		g := newGitState()
		sc := scope{event: "pull_request_target", envs: []map[string]githubactions.Value{{"X": {Text: s}}}, meter: &meter{}}
		step := &githubactions.Step{Run: githubactions.Value{Text: s}}
		for range 2 {
			if x := g.follow(sc, step, ".", true); x != nil && !slices.Contains([]string{"git checkout", "git switch", "git reset", "git merge", "git pull"}, x.what) {
				t.Fatalf("found %+v", x)
			}
		}
		g.replaced("a")
	})
}
