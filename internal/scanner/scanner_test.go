// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/scannertest"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

var now = time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)

// fakeLock is the fake adapter used by most tests: it handles files named
// "fake.lock".
func fakeLock() *scannertest.Adapter {
	return &scannertest.Adapter{AdapterName: "fake", Base: "fake.lock"}
}

func registry(t *testing.T, adapters ...domain.EcosystemAdapter) *scanner.Registry {
	t.Helper()
	r, err := scanner.NewRegistry(adapters...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func scan(t *testing.T, dir string, opts scanner.Options) *scanner.Result {
	t.Helper()
	if opts.Registry == nil {
		opts.Registry = registry(t, fakeLock())
	}
	res, err := scanner.Scan(context.Background(), dir, opts)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return res
}

func statuses(res *scanner.Result) map[string]domain.FileStatus {
	out := map[string]domain.FileStatus{}
	for _, f := range res.Coverage.Files {
		out[f.Path] = f.Status
	}
	return out
}

func codes(reasons []domain.ExitReason) []string {
	var out []string
	for _, r := range reasons {
		out = append(out, string(r.Code)+" "+r.Subject)
	}
	return out
}

func TestScanEmptyDirectory(t *testing.T) {
	res := scan(t, t.TempDir(), scanner.Options{})
	if len(res.Coverage.Files) != 0 || len(res.Skipped) != 0 || res.Graph.Len() != 0 {
		t.Errorf("unexpected result: %+v", res)
	}
	if r := res.ExitReasons(now); len(r) != 0 {
		t.Errorf("exit reasons = %v, want none", r)
	}
}

func TestScanCoverageFailClosed(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"fake.lock":                   "left-pad@1.3.0\nlodash@4.17.21\n",
		"broken/fake.lock":            "error\n",
		"web/package-lock.json":       "{}",
		"README.md":                   "not a manifest",
		"node_modules/x/package.json": "{}",
		".git/config":                 "",
	}, temprepo.Options{})
	res := scan(t, dir, scanner.Options{})

	want := map[string]domain.FileStatus{
		"broken/fake.lock":      domain.FileParseError,
		"fake.lock":             domain.FileScanned,
		"web/package-lock.json": domain.FileUnsupported,
	}
	if diff := cmp.Diff(want, statuses(res)); diff != "" {
		t.Errorf("statuses (-want +got):\n%s", diff)
	}
	if res.Graph.Len() != 2 {
		t.Errorf("graph has %d packages, want 2", res.Graph.Len())
	}
	wantReasons := []string{"COVERAGE_UNSUPPORTED web/package-lock.json", "PARSE_ERROR broken/fake.lock"}
	if diff := cmp.Diff(wantReasons, codes(res.ExitReasons(now))); diff != "" {
		t.Errorf("exit reasons (-want +got):\n%s", diff)
	}
	if got := domain.ResolveExitCode(res.ExitReasons(now)); got != domain.ExitIncomplete {
		t.Errorf("exit code = %d, want 3", got)
	}
	var skipped []string
	for _, s := range res.Skipped {
		skipped = append(skipped, string(s.Reason)+" "+s.Path)
	}
	if diff := cmp.Diff([]string{"ignored_dir .git", "ignored_dir node_modules"}, skipped); diff != "" {
		t.Errorf("skipped (-want +got):\n%s", diff)
	}

	// --allow-partial accepts the unsupported file, never the parse error,
	// and keeps both visible.
	partial := scan(t, dir, scanner.Options{AllowPartial: true})
	if diff := cmp.Diff([]string{"PARSE_ERROR broken/fake.lock"}, codes(partial.ExitReasons(now))); diff != "" {
		t.Errorf("allow partial: exit reasons (-want +got):\n%s", diff)
	}
	if !partial.Coverage.AllowPartial || partial.Gaps() != 2 {
		t.Errorf("allow partial: AllowPartial=%v Gaps=%d, want true and 2", partial.Coverage.AllowPartial, partial.Gaps())
	}
	if partial.Coverage.Complete(now) {
		t.Error("partial coverage reported as complete")
	}
}

func TestScanWithoutAdaptersReportsKnownFilesAsUnsupported(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"package-lock.json":        "{}",
		"go.mod":                   "module x\n",
		".github/workflows/ci.yml": "on: push\n",
		"Dockerfile":               "FROM scratch\n",
	}, temprepo.Options{})
	res := scan(t, dir, scanner.Options{Registry: registry(t)})
	for _, f := range res.Coverage.Files {
		if f.Status != domain.FileUnsupported || f.Detail == "" {
			t.Errorf("%s: status %s detail %q, want unsupported with a detail", f.Path, f.Status, f.Detail)
		}
	}
	if len(res.Coverage.Files) != 4 {
		t.Errorf("got %d files, want 4", len(res.Coverage.Files))
	}
}

func TestScanTargetErrors(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"file.txt": "x"}, temprepo.Options{})
	if _, err := scanner.Scan(context.Background(), filepath.Join(dir, "missing"), scanner.Options{}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing target: err = %v, want ErrNotExist", err)
	}
	if _, err := scanner.Scan(context.Background(), filepath.Join(dir, "file.txt"), scanner.Options{}); !errors.Is(err, scanner.ErrNotDirectory) {
		t.Errorf("file target: err = %v, want ErrNotDirectory", err)
	}
}

// TestScanDeterministicUnderConcurrency scans many files with adapters that
// take random time, one of which panics, and checks that every concurrency
// level yields exactly the same result.
func TestScanDeterministicUnderConcurrency(t *testing.T) {
	files := map[string]string{}
	for i := range 120 {
		files[fmt.Sprintf("d%02d/s%d/fake.lock", i%17, i)] = fmt.Sprintf("pkg%d@1.0.%d\nshared@2.0.0\n", i, i%5)
	}
	files["boom/fake.lock"] = "panic\n"
	files["bad/fake.lock"] = "error\n"
	files["z/yarn.lock"] = ""
	dir := temprepo.New(t, files, temprepo.Options{})

	slow := fakeLock()
	base := *slow
	slow.ParseFunc = func(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
		time.Sleep(time.Duration(rand.IntN(300)) * time.Microsecond)
		return base.Parse(ctx, fsys, p)
	}
	reg := registry(t, slow)

	type snapshot struct {
		Files   []domain.FileCoverage
		Nodes   []string
		Reasons []string
	}
	take := func(conc int) snapshot {
		res := scan(t, dir, scanner.Options{Registry: reg, Concurrency: conc})
		var nodes []string
		for _, n := range res.Graph.Nodes() {
			nodes = append(nodes, fmt.Sprintf("%s d=%d %s", n.Key, n.Depth, n.Package.Relationship))
		}
		return snapshot{res.Coverage.Files, nodes, codes(res.ExitReasons(now))}
	}
	want := take(1)
	if len(want.Files) != 123 || len(want.Nodes) != 121 {
		t.Fatalf("got %d files and %d packages, want 123 and 121", len(want.Files), len(want.Nodes))
	}
	for _, f := range want.Files {
		if f.Path == "boom/fake.lock" && (f.Status != domain.FileParseError || !strings.Contains(f.Detail, "panicked")) {
			t.Errorf("panicking adapter: %+v", f)
		}
	}
	for _, conc := range []int{2, 8, 64, 0} {
		for range 3 {
			if diff := cmp.Diff(want, take(conc)); diff != "" {
				t.Fatalf("concurrency %d differs (-1 +%d):\n%s", conc, conc, diff)
			}
		}
	}
}

func TestScanCancellation(t *testing.T) {
	files := map[string]string{}
	for i := range 20 {
		files[fmt.Sprintf("p%d/fake.lock", i)] = "a@1.0.0\n"
	}
	dir := temprepo.New(t, files, temprepo.Options{})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scanner.Scan(ctx, dir, scanner.Options{Registry: registry(t, fakeLock())}); !errors.Is(err, context.Canceled) {
		t.Errorf("pre-cancelled: err = %v, want context.Canceled", err)
	}

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	var started atomic.Int32
	blocking := &scannertest.Adapter{AdapterName: "block", Base: "fake.lock",
		ParseFunc: func(ctx context.Context, _ fs.FS, _ string) (*domain.ParseResult, error) {
			if started.Add(1) == 1 {
				cancel()
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	_, err := scanner.Scan(ctx, dir, scanner.Options{Registry: registry(t, blocking), Concurrency: 2})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled mid-scan: err = %v, want context.Canceled", err)
	}
}

func TestScanParseTimeout(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"fake.lock": "a@1.0.0\n"}, temprepo.Options{})
	release := make(chan struct{})
	defer close(release)
	stuck := &scannertest.Adapter{AdapterName: "stuck", Base: "fake.lock",
		ParseFunc: func(context.Context, fs.FS, string) (*domain.ParseResult, error) {
			<-release // ignores its context on purpose
			return &domain.ParseResult{}, nil
		}}
	res := scan(t, dir, scanner.Options{Registry: registry(t, stuck), ParseTimeout: 20 * time.Millisecond})
	f := res.Coverage.Files[0]
	if f.Status != domain.FileParseError || !strings.Contains(f.Detail, "timed out") {
		t.Errorf("got %+v, want a timeout parse error", f)
	}
}

func TestScanAdapterContractViolations(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"a/fake.lock": "", "b/other.lock": ""}, temprepo.Options{})
	nilResult := &scannertest.Adapter{AdapterName: "nil", Base: "fake.lock",
		ParseFunc: func(context.Context, fs.FS, string) (*domain.ParseResult, error) { return nil, nil }}
	panicky := &scannertest.Adapter{AdapterName: "handles", Eco: domain.EcosystemGo,
		HandlesFunc: func(p string) bool {
			if strings.HasSuffix(p, "other.lock") {
				panic("bad handles")
			}
			return false
		}}
	res := scan(t, dir, scanner.Options{Registry: registry(t, nilResult, panicky)})
	want := map[string]domain.FileStatus{"a/fake.lock": domain.FileParseError, "b/other.lock": domain.FileParseError}
	if diff := cmp.Diff(want, statuses(res)); diff != "" {
		t.Errorf("statuses (-want +got):\n%s", diff)
	}
}

func TestScanSanitizesDetails(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"fake.lock": ""}, temprepo.Options{})
	noisy := &scannertest.Adapter{AdapterName: "noisy", Base: "fake.lock",
		ParseFunc: func(context.Context, fs.FS, string) (*domain.ParseResult, error) {
			return nil, errors.New("bad\x1b[31m\nline" + strings.Repeat("x", 4000))
		}}
	res := scan(t, dir, scanner.Options{Registry: registry(t, noisy)})
	d := res.Coverage.Files[0].Detail
	if strings.ContainsAny(d, "\x1b\n") || len(d) > 520 {
		t.Errorf("detail not sanitized (%d bytes): %q", len(d), d[:min(len(d), 40)])
	}
}

func TestScanIgnoreDirsOption(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"vendor/fake.lock": "a@1.0.0\n", "node_modules/fake.lock": "b@1.0.0\n"}, temprepo.Options{})
	res := scan(t, dir, scanner.Options{IgnoreDirs: []string{"vendor"}})
	want := map[string]domain.FileStatus{"node_modules/fake.lock": domain.FileScanned}
	if diff := cmp.Diff(want, statuses(res)); diff != "" {
		t.Errorf("statuses (-want +got):\n%s", diff)
	}
}

func TestScanCoverageSortedByPath(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"a/fake.lock":   "x@1.0.0\n",
		"a-b/fake.lock": "y@1.0.0\n",
		"a/b/go.mod":    "module m\n",
		"fake.lock":     "z@1.0.0\n",
	}, temprepo.Options{})
	res := scan(t, dir, scanner.Options{})
	var got []string
	for _, f := range res.Coverage.Files {
		got = append(got, f.Path)
	}
	want := []string{"a-b/fake.lock", "a/b/go.mod", "a/fake.lock", "fake.lock"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("coverage order (-want +got):\n%s", diff)
	}
}

// TestScanCollectsRequirements checks that declared requirements are
// merged across files, deduplicated, ordered, and that an adapter that
// returns an invalid requirement makes its file fail to parse.
func TestScanCollectsRequirements(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"a/req.lock": "", "b/req.lock": "", "bad/req.lock": ""}, temprepo.Options{})
	adapter := &scannertest.Adapter{AdapterName: "req", Base: "req.lock",
		ParseFunc: func(_ context.Context, _ fs.FS, p string) (*domain.ParseResult, error) {
			shared := domain.Requirement{Ecosystem: domain.EcosystemPyPI, Name: "shared", Kind: domain.RequirementRegistry,
				Location: domain.Location{Path: "a/req.lock", Line: 2}}
			own := domain.Requirement{Ecosystem: domain.EcosystemPyPI, Name: "own", Specifier: ">=1", Kind: domain.RequirementRegistry,
				Location: domain.Location{Path: p, Line: 1}}
			if strings.HasPrefix(p, "bad/") {
				own.Kind = "bogus"
			}
			return &domain.ParseResult{Graph: domain.NewDependencyGraph(), Requirements: []domain.Requirement{shared, own}}, nil
		}}
	res := scan(t, dir, scanner.Options{Registry: registry(t, adapter)})
	if st := statuses(res); st["bad/req.lock"] != domain.FileParseError || st["a/req.lock"] != domain.FileScanned {
		t.Errorf("statuses = %v", st)
	}
	var got []string
	for _, r := range res.Requirements {
		got = append(got, fmt.Sprintf("%s:%d:%s", r.Location.Path, r.Location.Line, r.Name))
	}
	want := []string{"a/req.lock:1:own", "a/req.lock:2:shared", "b/req.lock:1:own"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("requirements (-want +got):\n%s", diff)
	}
	if n := len(res.Unresolved()); n != 3 {
		t.Errorf("unresolved = %d, want 3", n)
	}
}

func TestScanAcknowledgements(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"fake.lock":             "left-pad@1.3.0\n",
		"broken/fake.lock":      "error\n",
		"legacy/Gemfile.lock":   "GEM\n",
		"web/package-lock.json": "{}",
	}, temprepo.Options{})
	ack := func(exp time.Time) domain.Acknowledgement {
		return domain.Acknowledgement{Reason: "not supported yet", Expires: exp}
	}
	res := scan(t, dir, scanner.Options{Acknowledgements: map[string]domain.Acknowledgement{
		"legacy/Gemfile.lock":   ack(now.Add(24 * time.Hour)),
		"web/package-lock.json": ack(now),
		// Files that failed to parse or were parsed cannot be acknowledged.
		"broken/fake.lock": ack(now.Add(24 * time.Hour)),
		"fake.lock":        ack(now.Add(24 * time.Hour)),
		// A path that is not in the scan changes nothing.
		"missing/Gemfile.lock": ack(now.Add(24 * time.Hour)),
	}})

	acked := map[string]bool{}
	for _, f := range res.Coverage.Files {
		acked[f.Path] = f.Acknowledgement != nil
	}
	want := map[string]bool{
		"broken/fake.lock":      false,
		"fake.lock":             false,
		"legacy/Gemfile.lock":   true,
		"web/package-lock.json": true,
	}
	if diff := cmp.Diff(want, acked); diff != "" {
		t.Errorf("acknowledged files (-want +got):\n%s", diff)
	}
	// The acknowledgement of web/package-lock.json expires at now.
	wantReasons := []string{"COVERAGE_UNSUPPORTED web/package-lock.json", "PARSE_ERROR broken/fake.lock"}
	if diff := cmp.Diff(wantReasons, codes(res.ExitReasons(now))); diff != "" {
		t.Errorf("exit reasons (-want +got):\n%s", diff)
	}
	// Before it expires, only the parse error is left.
	if diff := cmp.Diff([]string{"PARSE_ERROR broken/fake.lock"}, codes(res.ExitReasons(now.Add(-time.Second)))); diff != "" {
		t.Errorf("exit reasons before expiry (-want +got):\n%s", diff)
	}
	if res.Gaps() != 3 {
		t.Errorf("Gaps() = %d, want 3: acknowledged files stay gaps", res.Gaps())
	}
}

// TestScanSharedNames: a file whose name is no proof may turn out to be
// something else. Every other failure, and the same answer for a certain
// name, stays a gap.
func TestScanSharedNames(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"requirements/notes.txt": "", "requirements/broken.txt": "", "requirements/prod.txt": "", "requirements.txt": "",
	}, temprepo.Options{})
	adapter := &scannertest.Adapter{AdapterName: "py", HandlesFunc: func(p string) bool { return strings.HasSuffix(p, ".txt") },
		ParseFunc: func(_ context.Context, _ fs.FS, p string) (*domain.ParseResult, error) {
			switch p {
			case "requirements/broken.txt":
				return nil, errors.New("bad line")
			case "requirements/prod.txt":
				return &domain.ParseResult{Graph: domain.NewDependencyGraph()}, nil
			}
			return nil, fmt.Errorf("%s: %w", p, domain.ErrNotDependencyFile)
		}}
	res := scan(t, dir, scanner.Options{Registry: registry(t, adapter)})
	want := map[string]domain.FileStatus{
		"requirements/broken.txt": domain.FileParseError, "requirements/prod.txt": domain.FileScanned, "requirements.txt": domain.FileParseError,
	}
	if diff := cmp.Diff(want, statuses(res)); diff != "" {
		t.Errorf("coverage (-want +got):\n%s", diff)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Path != "requirements/notes.txt" || res.Skipped[0].Reason != scanner.SkipNotDependencyFile || res.Skipped[0].Reason.Incomplete() {
		t.Errorf("skipped = %+v, want requirements/notes.txt", res.Skipped)
	}
	// Without an adapter nobody can tell, and the name alone is no gap.
	res = scan(t, dir, scanner.Options{})
	if diff := cmp.Diff(map[string]domain.FileStatus{"requirements.txt": domain.FileUnsupported}, statuses(res)); diff != "" {
		t.Errorf("coverage without an adapter (-want +got):\n%s", diff)
	}
}

// TestScanAnyText: a file whose name says nothing is only mentioned when its
// content is that of a dependency file, or could not be read.
func TestScanAnyText(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"a/notes.txt": "", "a/prod.txt": "", "a/broken.txt": "", "a/large.txt": strings.Repeat("x", 200),
	}, temprepo.Options{})
	adapter := &scannertest.Adapter{AdapterName: "py", HandlesFunc: func(p string) bool { return strings.HasSuffix(p, ".txt") },
		ParseFunc: func(_ context.Context, _ fs.FS, p string) (*domain.ParseResult, error) {
			switch p {
			case "a/broken.txt":
				return nil, errors.New("bad line")
			case "a/prod.txt":
				return &domain.ParseResult{Graph: domain.NewDependencyGraph()}, nil
			}
			return nil, fmt.Errorf("%s: %w", p, domain.ErrNotDependencyFile)
		}}
	opts := scanner.Options{Registry: registry(t, adapter), MaxFileSize: 100, Progress: new(scanner.Progress)}
	res := scan(t, dir, opts)
	want := map[string]domain.FileStatus{"a/broken.txt": domain.FileParseError, "a/prod.txt": domain.FileScanned}
	if diff := cmp.Diff(want, statuses(res)); diff != "" {
		t.Errorf("coverage (-want +got):\n%s", diff)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Path != "a/large.txt" || res.Skipped[0].Reason.Incomplete() {
		t.Errorf("skipped = %+v, want a/large.txt", res.Skipped)
	}
	if done, total, _ := opts.Progress.Files(); done != 0 || total != 0 {
		t.Errorf("progress %d of %d, want files with a telling name only", done, total)
	}

	// An exclusion says that it may have left something out.
	opts.Progress = nil
	opts.Exclusions = exclude("a/")
	res = scan(t, dir, opts)
	if x := res.Exclusions[0]; x.Status != scanner.ExclusionApplied || !x.Incomplete || len(x.Files) != 0 {
		t.Errorf("excluded directory: %+v", x)
	}
	opts.Exclusions = exclude("a/prod.txt")
	res = scan(t, dir, opts)
	if x := res.Exclusions[0]; x.Status != scanner.ExclusionApplied || len(x.Files) != 1 {
		t.Errorf("excluded file: %+v", x)
	}
}
