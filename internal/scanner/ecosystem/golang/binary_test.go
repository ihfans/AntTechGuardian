// SPDX-License-Identifier: AGPL-3.0-or-later

package golang_test

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/golang"
	goversion "github.com/ihfans/AntTechGuardian/internal/version/golang"
)

func TestIsExecutable(t *testing.T) {
	for name, tc := range map[string]struct {
		header string
		want   bool
	}{
		"elf":           {"\x7fELF\x02\x01", true},
		"pe":            {"MZ\x90\x00", true},
		"macho64":       {"\xcf\xfa\xed\xfe", true},
		"macho32 be":    {"\xfe\xed\xfa\xce", true},
		"universal":     {"\xca\xfe\xba\xbe", true},
		"xcoff64":       {"\x01\xf7\x00\x00", true},
		"plan9 amd64":   {"\x00\x00\x8a\x97", true},
		"script":        {"#!/bin/sh\n", false},
		"text":          {"module x", false},
		"empty":         {"", false},
		"one byte":      {"M", false},
		"short elf":     {"\x7fEL", false},
		"wasm":          {"\x00asm", false},
		"zip":           {"PK\x03\x04", false},
		"short unknown": {"\x00\x00\x8a", false},
	} {
		if got := golang.IsExecutable([]byte(tc.header)); got != tc.want {
			t.Errorf("%s: IsExecutable = %v, want %v", name, got, tc.want)
		}
	}
}

func TestParseBinaryRejectsNonGoFiles(t *testing.T) {
	fsys := fstest.MapFS{
		"script":  {Data: []byte("#!/bin/sh\necho hi\n")},
		"empty":   {Data: nil},
		"elf":     {Data: []byte("\x7fELF\x02\x01\x01\x00garbage that is not an ELF file at all")},
		"class":   {Data: []byte("\xca\xfe\xba\xbe\x00\x00\x00\x34 java class file")},
		"pe":      {Data: []byte("MZ this is not a PE file")},
		"testbin": {Data: mustRead(t, os.Args[0])[:64]}, // truncated executable
	}
	for name := range fsys {
		_, err := golang.ParseBinary(context.Background(), fsys, name)
		if !errors.Is(err, golang.ErrNotGoBinary) {
			t.Errorf("%s: err = %v, want ErrNotGoBinary", name, err)
		}
	}
	if _, err := golang.ParseBinary(context.Background(), fsys, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: err = %v", err)
	}
	dir := fstest.MapFS{"d": {Mode: fs.ModeDir}}
	if _, err := golang.ParseBinary(context.Background(), dir, "d"); err == nil || errors.Is(err, golang.ErrNotGoBinary) {
		t.Errorf("directory: err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := golang.ParseBinary(ctx, fsys, "script"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: err = %v", err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	data, err := os.ReadFile(p) //nolint:gosec // test reads its own binary or a file it built
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// testBinary builds, once per test run, a small Go program with a
// dependency served from a local file proxy, a dependency replaced by
// another module version and a dependency replaced by a local directory.
var testBinary = sync.OnceValues(buildTestBinary)

func buildTestBinary() (string, error) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return "", errSkip
	}
	root, err := os.MkdirTemp("", "antguard-gobin-")
	if err != nil {
		return "", err
	}
	proxy := filepath.Join(root, "proxy")
	for _, m := range []struct{ path, version, pkg string }{
		{"example.com/dep", "v1.2.3", "dep"},
		{"example.com/depfork", "v1.2.4", "dep"},
	} {
		if err := addProxyModule(proxy, filepath.Join(root, "src", m.path), m.path, m.version, m.pkg); err != nil {
			return "", err
		}
	}
	app := filepath.Join(root, "app")
	files := map[string]string{
		"go.mod": `module example.com/app

go 1.22

require (
	example.com/dep v1.2.3
	example.com/local v0.0.0
	example.com/replaced v1.0.0
)

replace example.com/replaced => example.com/depfork v1.2.4

replace example.com/local => ./local
`,
		"main.go":        "package main\n\nimport (\n\t\"example.com/dep\"\n\tlocal \"example.com/local\"\n\trep \"example.com/replaced\"\n)\n\nfunc main() { println(dep.Name, local.Name, rep.Name) }\n",
		"local/go.mod":   "module example.com/local\n\ngo 1.22\n",
		"local/local.go": "package local\n\nconst Name = \"local\"\n",
	}
	for name, data := range files {
		if err := writeFile(filepath.Join(app, name), data); err != nil {
			return "", err
		}
	}
	env := append(os.Environ(),
		"CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod -modcacherw",
		"GOPROXY=file:///"+strings.TrimPrefix(filepath.ToSlash(proxy), "/"), "GOSUMDB=off", "GONOSUMDB=", "GOPRIVATE=",
		"GOMODCACHE="+filepath.Join(root, "modcache"), "GOWORK=off",
	)
	out := filepath.Join(root, "app.bin")
	cmd := exec.CommandContext(context.Background(), goBin, "build", "-trimpath", "-buildvcs=false", "-o", out, ".") //nolint:gosec // fixed arguments, test only
	cmd.Dir = app
	cmd.Env = env
	if msg, err := cmd.CombinedOutput(); err != nil {
		return "", errors.New("go build: " + err.Error() + "\n" + string(msg))
	}
	return out, nil
}

var errSkip = errors.New("go command not available")

// addProxyModule writes a module with one package to a GOPROXY file tree.
// The replacement module declares the path of the module it replaces, as
// forks of a module usually do not; the go command accepts either.
func addProxyModule(proxy, src, path, version, pkg string) error {
	modFile := "module " + path + "\n\ngo 1.22\n"
	if path == "example.com/depfork" {
		modFile = "module example.com/replaced\n\ngo 1.22\n"
	}
	if err := writeFile(filepath.Join(src, "go.mod"), modFile); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(src, pkg+".go"), "package "+pkg+"\n\nconst Name = \""+path+"\"\n"); err != nil {
		return err
	}
	dir := filepath.Join(proxy, filepath.FromSlash(path), "@v")
	if err := writeFile(filepath.Join(dir, "list"), version+"\n"); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, version+".info"), `{"Version":"`+version+`"}`); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, version+".mod"), modFile); err != nil {
		return err
	}
	zf, err := os.Create(filepath.Join(dir, version+".zip")) //nolint:gosec // path built by the test
	if err != nil {
		return err
	}
	defer zf.Close()
	return modzip.CreateFromDir(zf, module.Version{Path: path, Version: version}, src)
}

func writeFile(p, data string) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(data), 0o600)
}

func TestParseBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a Go program")
	}
	bin, err := testBinary()
	if errors.Is(err, errSkip) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Remove the build tree when the last test using it finishes.
		_ = os.RemoveAll(filepath.Dir(bin))
	})
	fsys := os.DirFS(filepath.Dir(bin))
	res, err := golang.ParseBinary(context.Background(), fsys, filepath.Base(bin))
	if err != nil {
		t.Fatal(err)
	}
	stdlib, err := goversion.ToolchainToSemver(strings.Fields(runtime.Version())[0])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"example.com/dep@v1.2.3 ",
		"example.com/depfork@v1.2.4 ",
		"stdlib@" + stdlib + " ",
	}
	got := summary(t, res)
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	for _, k := range res.Graph.Keys() {
		p, _ := res.Graph.Package(k)
		if p.Scope != domain.ScopeProd || len(p.Locations) != 1 || p.Locations[0].Path != "app.bin" {
			t.Errorf("%s: scope %q locations %v", k, p.Scope, p.Locations)
		}
	}
	if _, ok := res.Graph.Package("pkg:golang/stdlib@" + stdlib); !ok {
		t.Errorf("stdlib purl missing: %v", res.Graph.Keys())
	}

	// The same through a file system whose files do not support ReadAt.
	res2, err := golang.ParseBinary(context.Background(), noReaderAtFS{fsys}, filepath.Base(bin))
	if err != nil {
		t.Fatal(err)
	}
	if got2 := summary(t, res2); !slices.Equal(got2, want) {
		t.Errorf("without ReadAt: got %q", got2)
	}
}

// noReaderAtFS hides the io.ReaderAt method of the files it opens.
type noReaderAtFS struct{ fs.FS }

type plainFile struct {
	r    io.Reader
	stat func() (fs.FileInfo, error)
	cl   func() error
}

func (f plainFile) Read(p []byte) (int, error) { return f.r.Read(p) }
func (f plainFile) Stat() (fs.FileInfo, error) { return f.stat() }
func (f plainFile) Close() error               { return f.cl() }

func (n noReaderAtFS) Open(name string) (fs.File, error) {
	f, err := n.FS.Open(name)
	if err != nil {
		return nil, err
	}
	return plainFile{r: f, stat: f.Stat, cl: f.Close}, nil
}

func FuzzIsExecutable(f *testing.F) {
	for _, s := range []string{"\x7fELF", "MZ", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "\x01\xdf", "#!", ""} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		golang.IsExecutable(data)
	})
}

// FuzzParseBinary feeds arbitrary bytes, prefixed with each recognized
// magic number, to ParseBinary. It must never panic and must either fail or
// return a valid graph.
func FuzzParseBinary(f *testing.F) {
	f.Add([]byte("\x7fELF\x02\x01\x01\x00"))
	f.Add([]byte("MZ\x90\x00\x03\x00\x00\x00"))
	f.Add([]byte("\xcf\xfa\xed\xfe\x0c\x00\x00\x01"))
	f.Add([]byte("\xca\xfe\xba\xbe\x00\x00\x00\x02"))
	f.Add([]byte("\x01\xf7\x00\x00"))
	f.Add([]byte("\x00\x00\x8a\x97"))
	if exe, err := os.ReadFile(os.Args[0]); err == nil && len(exe) > 0 {
		f.Add(exe[:min(len(exe), 4096)])
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fsys := fstest.MapFS{"bin": {Data: data}}
		res, err := golang.ParseBinary(context.Background(), fsys, "bin")
		if err != nil {
			return
		}
		for _, k := range res.Graph.Keys() {
			p, _ := res.Graph.Package(k)
			if err := p.Validate(); err != nil {
				t.Fatal(err)
			}
		}
	})
}
