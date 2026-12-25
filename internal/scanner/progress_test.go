// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

func TestScanProgress(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"a/Gemfile.lock": "GEM\n", "b/Gemfile.lock": "GEM\n", "README": ""}, temprepo.Options{})
	p := new(Progress)
	if _, _, ok := p.Files(); ok {
		t.Error("the number of files is known before the walk")
	}
	if _, err := Scan(t.Context(), dir, Options{Progress: p}); err != nil {
		t.Fatal(err)
	}
	if done, total, ok := p.Files(); !ok || done != 2 || total != 2 || p.Entries() != 5 {
		t.Errorf("%d of %d files (known %t), %d entries", done, total, ok, p.Entries())
	}
}
