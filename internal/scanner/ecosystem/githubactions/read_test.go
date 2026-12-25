// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"testing"
	"testing/fstest"
)

// TestReadRefusesWhatParseRefuses: an image name is only checked when the
// packages are made, and Read must not accept a file without that.
func TestReadRefusesWhatParseRefuses(t *testing.T) {
	const name = ".github/workflows/ci.yml"
	for _, job := range []string{
		"steps:\n      - uses: docker://alpWne:3.20\n",
		"container: alpWne:3.20\n    steps: []\n",
	} {
		fsys := fstest.MapFS{name: {Data: []byte("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    " + job)}}
		_, parseErr := Adapter{}.Parse(t.Context(), fsys, name)
		_, readErr := Read(t.Context(), fsys, name)
		if parseErr == nil || readErr == nil {
			t.Errorf("%q: Parse says %v, Read says %v", job, parseErr, readErr)
		}
	}
}
