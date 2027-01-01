// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"
)

func TestExpandWorkspaces(t *testing.T) {
	m := `{}`
	fsys := files(
		"a/package.json", m,
		"a/b/package.json", m,
		"a/b/c/package.json", m,
		"a/node_modules/x/package.json", m,
		"a/.hidden/package.json", m,
		"d/e/package.json", m,
		"d/f/readme", "x",
		"g/package.json", m,
	)
	for _, tc := range []struct {
		patterns []string
		want     []string
	}{
		{[]string{"a/*"}, []string{"a/b"}},
		{[]string{"a/**"}, []string{"a", "a/b", "a/b/c"}},
		{[]string{"**/c"}, []string{"a/b/c"}},
		{[]string{"d/*", "g", "./a/", "nope/*"}, []string{"a", "d/e", "g"}},
		{[]string{"*", "!a"}, []string{"g"}},
		{[]string{"a/*/c", "a/b/c"}, []string{"a/b/c"}},
		{[]string{"."}, nil},
		{nil, nil},
	} {
		got, err := ExpandWorkspaces(context.Background(), fsys, ".", tc.patterns)
		if err != nil {
			t.Errorf("%v: %v", tc.patterns, err)
			continue
		}
		if d := cmp.Diff(tc.want, got); d != "" {
			t.Errorf("%v (-want +got):\n%s", tc.patterns, d)
		}
	}
	for _, bad := range []string{"../x", "/x", "a/[", "a\\b"} {
		if _, err := ExpandWorkspaces(context.Background(), fsys, ".", []string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	got, err := ExpandWorkspaces(context.Background(), fsys, "a", []string{"*"})
	if err != nil || !slices.Equal(got, []string{"b"}) {
		t.Errorf("relative to a: %v, %v", got, err)
	}
}

func TestExpandWorkspacesBounded(t *testing.T) {
	defer func(n int) { maxWorkspaceDirs = n }(maxWorkspaceDirs)
	maxWorkspaceDirs = 500
	fsys := fstest.MapFS{}
	for i := range 10 {
		for j := range 60 {
			fsys[fmt.Sprintf("d%d/e%d/package.json", i, j)] = &fstest.MapFile{Data: []byte("{}")}
		}
	}
	if _, err := ExpandWorkspaces(context.Background(), fsys, ".", []string{"**"}); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("error = %v", err)
	}
}
