// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestRunOffline(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "PyPI")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, events := range map[string]string{
		"TEST-1": `{"introduced":"0"},{"last_affected":"2.6.0-NA"}`,
		"TEST-2": `{"introduced":"0"},{"last_affected":"2.6.0"}`,
	} {
		w, err := z.Create(name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		_, err = w.Write([]byte(`{"id":"` + name + `","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"demo"},` +
			`"ranges":[{"type":"ECOSYSTEM","events":[` + events + `]}]}]}`))
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "all.zip"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, log bytes.Buffer
	missed, err := run(t.Context(), filepath.Dir(dir), true, &out, &log)
	if err != nil || missed != 0 {
		t.Fatalf("missed %d, %v", missed, err)
	}
	for _, want := range []string{"\t2.5.0\taffected\t", "\t2.6.0\taffected\t", "\t2.6.1\tnot-affected\t", "\t2.6.0.post1\tnot-evaluable\t"} {
		if !strings.Contains(out.String(), "PyPI\tTEST-1\tdemo\t2.6.0-NA"+want) {
			t.Errorf("no line with %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "TEST-2") {
		t.Error("a record with valid bounds was asked about")
	}
	if !strings.Contains(log.String(), "PyPI: 1 invalid bounds") || !strings.Contains(log.String(), "npm: skipped") {
		t.Errorf("log:\n%s", log.String())
	}
}

func TestAround(t *testing.T) {
	got := around(domain.EcosystemGo, "19.03.9")
	for _, want := range []string{"18.99.0", "19.2.0", "19.3.8", "19.3.9-rc.1", "19.3.9", "19.3.10", "19.4.0", "20.0.0"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s is missing in %v", want, got)
		}
	}
	if got := around(domain.EcosystemGo, "unknown"); got != nil {
		t.Errorf("got %v", got)
	}
}
