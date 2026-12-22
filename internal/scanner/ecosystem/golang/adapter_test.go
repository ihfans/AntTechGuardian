// SPDX-License-Identifier: AGPL-3.0-or-later

package golang_test

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/golang"
)

func mapFS(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for name, data := range files {
		m[name] = &fstest.MapFile{Data: []byte(data), Mode: 0o644}
	}
	return m
}

func parse(t *testing.T, files map[string]string, p string) (*domain.ParseResult, error) {
	t.Helper()
	return golang.Adapter{}.Parse(context.Background(), mapFS(files), p)
}

// summary renders the packages of a result as "name@version rel" lines,
// with "*" for roots.
func summary(t *testing.T, res *domain.ParseResult) []string {
	t.Helper()
	var out []string
	for _, k := range res.Graph.Keys() {
		p, _ := res.Graph.Package(k)
		s := p.Name + "@" + p.Version + " " + string(p.Relationship)
		if res.Graph.IsRoot(k) {
			s += " *"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func TestRegisteredInDefaultRegistry(t *testing.T) {
	a, err := scanner.DefaultRegistry().Match("sub/go.mod")
	if err != nil || a == nil || a.Ecosystem() != domain.EcosystemGo {
		t.Fatalf("default registry match = %v, %v", a, err)
	}
}

func TestHandles(t *testing.T) {
	a := golang.Adapter{}
	for p, want := range map[string]bool{
		"go.mod": true, "go.sum": true, "a/b/go.mod": true, "x/go.sum": true,
		"go.work": false, "go.mod.bak": false, "my-go.mod": false, "go.sum/x": false, "bin/app": false,
	} {
		if got := a.Handles(p); got != want {
			t.Errorf("Handles(%q) = %v, want %v", p, got, want)
		}
	}
	if a.Name() != "gomod" || a.Ecosystem() != domain.EcosystemGo {
		t.Errorf("name %q ecosystem %q", a.Name(), a.Ecosystem())
	}
}

func TestPURL(t *testing.T) {
	for _, tc := range []struct{ path, version, want string }{
		{"github.com/spf13/cobra", "v1.10.2", "pkg:golang/github.com/spf13/cobra@v1.10.2"},
		{"github.com/cpuguy83/go-md2man/v2", "v2.0.6", "pkg:golang/github.com/cpuguy83/go-md2man/v2@v2.0.6"},
		{"github.com/BurntSushi/toml", "v1.6.0", "pkg:golang/github.com/burntsushi/toml@v1.6.0"},
		{"golang.org/x/mod", "v0.0.0-20240102150405-0123456789ab", "pkg:golang/golang.org/x/mod@v0.0.0-20240102150405-0123456789ab"},
		{"example.com/m", "v2.0.0+incompatible", "pkg:golang/example.com/m@v2.0.0%2Bincompatible"},
		{"stdlib", "v1.22.1", "pkg:golang/stdlib@v1.22.1"},
	} {
		got, err := golang.PURL(tc.path, tc.version)
		if err != nil || got != tc.want {
			t.Errorf("PURL(%q, %q) = %q, %v, want %q", tc.path, tc.version, got, err, tc.want)
		}
	}
	if _, err := golang.PURL("", "v1.0.0"); err == nil {
		t.Error("empty path accepted")
	}
}

func TestParseRejectsOtherFiles(t *testing.T) {
	if _, err := parse(t, map[string]string{"go.work": "go 1.22\n"}, "go.work"); err == nil {
		t.Error("go.work parsed")
	}
}

func TestParseHonoursCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := golang.Adapter{}.Parse(ctx, mapFS(map[string]string{"go.mod": "module x\n"}), "go.mod")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestParseMissingFile(t *testing.T) {
	_, err := parse(t, map[string]string{}, "go.mod")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
}

func TestParseTooLarge(t *testing.T) {
	big := "module x\n" + strings.Repeat("\n", int(golang.MaxManifestSize))
	_, err := parse(t, map[string]string{"go.mod": big}, "go.mod")
	if err == nil || !strings.Contains(err.Error(), "larger than the limit") {
		t.Errorf("err = %v", err)
	}
}
