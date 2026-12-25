// SPDX-License-Identifier: AGPL-3.0-or-later

package dbupdate

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/dbbundle"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev/kevtest"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv/osvtest"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

var fetchTime = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// newDB creates a database whose sources were fetched at the given times.
func newDB(t testing.TB, sources map[string]time.Time) string {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), storage.FileName)
	st, err := storage.Open(ctx, path, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(ctx, func(tx *storage.Tx) error {
		for name, at := range sources {
			if err := tx.SetSourceFreshness(ctx, storage.SourceFreshness{Source: name, FetchedAt: at}); err != nil {
				return err
			}
		}
		return tx.SetBuiltAt(ctx, fetchTime.Add(time.Minute))
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func execSQL(t testing.TB, path, statement string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(context.Background(), statement); err != nil {
		t.Fatal(err)
	}
}

func at(t time.Time) func() time.Time { return func() time.Time { return t } }

func export(t testing.TB, db string) (string, *ExportReport) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "bundle.tar.gz")
	rep, err := Export(context.Background(), ExportOptions{Path: db, Output: out, Now: at(fetchTime.Add(time.Hour))})
	if err != nil {
		t.Fatal(err)
	}
	return out, rep
}

// rawBundle packs any file as the database of a bundle.
func rawBundle(t testing.TB, db string, schemaVersion int64) string {
	t.Helper()
	f, err := os.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var b bytes.Buffer
	if _, _, err := dbbundle.Write(context.Background(), &b, f, schemaVersion); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := os.WriteFile(out, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func sources(t testing.TB, db string) map[string]time.Time {
	t.Helper()
	list, err := storage.SourcesOf(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]time.Time{}
	for _, s := range list {
		out[s.Source] = s.FetchedAt
	}
	return out
}

// onlyFiles checks what is in the directory of path.
func onlyFiles(t testing.TB, path string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("files %q, want %q", got, want)
	}
}

func TestBundleKeepsFetchTimes(t *testing.T) {
	db := newDB(t, map[string]time.Time{"osv-direct/Go": fetchTime, "cisa-kev": fetchTime.Add(-time.Hour)})
	bundle, exported := export(t, db)
	onlyFiles(t, db, storage.FileName)
	onlyFiles(t, bundle, "bundle.tar.gz")

	target := filepath.Join(t.TempDir(), "new", storage.FileName)
	month := fetchTime.Add(30 * 24 * time.Hour)
	var steps []Step
	rep, err := Import(context.Background(), ImportOptions{
		Bundle: bundle, Path: target, SHA256: exported.SHA256, Now: at(month), OnStep: func(s Step) { steps = append(steps, s) },
	})
	if err != nil {
		t.Fatal(err)
	}
	onlyFiles(t, target, storage.FileName, storage.FileName+".lock")
	if rep.Replaced || rep.Older != nil || rep.SHA256 != exported.SHA256 || rep.Database != exported.Database || len(steps) != 3 {
		t.Errorf("report %+v, steps %v", rep, steps)
	}
	if got := sources(t, target); !got["osv-direct/Go"].Equal(fetchTime) || !got["cisa-kev"].Equal(fetchTime.Add(-time.Hour)) || len(got) != 2 {
		t.Errorf("sources = %v", got)
	}
	if !rep.Metadata.BuiltAt.Equal(fetchTime.Add(time.Minute)) {
		t.Errorf("time of the last update changed to %v", rep.Metadata.BuiltAt)
	}

	// The same database gives the same bundle at any time, and so does the
	// imported one.
	again, second := export(t, db)
	if second.SHA256 != exported.SHA256 {
		t.Error("two exports of one database differ")
	}
	// Importing the same data again is not a step back.
	if rep, err := Import(context.Background(), ImportOptions{Bundle: again, Path: target, Now: at(month)}); err != nil || !rep.Replaced {
		t.Errorf("second import: %+v, %v", rep, err)
	}
}

func TestImportOlder(t *testing.T) {
	ctx := context.Background()
	bundle, _ := export(t, newDB(t, map[string]time.Time{"osv-direct/Go": fetchTime, "cisa-kev": fetchTime}))
	now := at(fetchTime.Add(time.Hour))
	newer := fetchTime.Add(time.Second)

	for name, tt := range map[string]struct {
		current map[string]time.Time
		want    []OlderSource
	}{
		"older for one source": {
			map[string]time.Time{"osv-direct/Go": newer, "cisa-kev": fetchTime.Add(-time.Hour)},
			[]OlderSource{{Source: "osv-direct/Go", Current: newer, Bundle: fetchTime}},
		},
		"source not in the bundle": {
			map[string]time.Time{"osv-direct/npm": fetchTime.Add(-48 * time.Hour)},
			[]OlderSource{{Source: "osv-direct/npm", Current: fetchTime.Add(-48 * time.Hour)}},
		},
		"older database":            {map[string]time.Time{"osv-direct/Go": fetchTime.Add(-time.Second)}, nil},
		"database without a source": {nil, nil},
	} {
		db := newDB(t, tt.current)
		before, err := os.ReadFile(db)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Import(ctx, ImportOptions{Bundle: bundle, Path: db, Now: now})
		if tt.want == nil {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		var older *OlderError
		if reason, _ := exitcode.ReasonOf(err); !errors.As(err, &older) || reason != domain.ReasonDBUpdateFailed || len(older.Sources) != 1 || older.Sources[0] != tt.want[0] {
			t.Fatalf("%s: error %v", name, err)
		}
		if after, _ := os.ReadFile(db); !bytes.Equal(before, after) {
			t.Errorf("%s: the database was changed", name)
		}
		onlyFiles(t, db, storage.FileName, storage.FileName+".lock")
		rep, err := Import(ctx, ImportOptions{Bundle: bundle, Path: db, Now: now, AllowOlder: true})
		if err != nil || rep.Older == nil || len(rep.Older.Sources) != 1 || !sources(t, db)["osv-direct/Go"].Equal(fetchTime) {
			t.Errorf("%s: with AllowOlder: %+v, %v", name, rep, err)
		}
	}

	// A database that cannot be read could be newer.
	db := filepath.Join(t.TempDir(), storage.FileName)
	if err := os.WriteFile(db, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	var older *OlderError
	if _, err := Import(ctx, ImportOptions{Bundle: bundle, Path: db, Now: now}); !errors.As(err, &older) || older.Unreadable == nil {
		t.Errorf("damaged database: %v", err)
	}
	if rep, err := Import(ctx, ImportOptions{Bundle: bundle, Path: db, Now: now, AllowOlder: true}); err != nil || rep.Older.Unreadable == nil {
		t.Errorf("damaged database with AllowOlder: %v", err)
	}
}

// TestImportRefuses: whatever is wrong with the bundle, the database and its
// directory stay as they are.
func TestImportRefuses(t *testing.T) {
	good := map[string]time.Time{"osv-direct/Go": fetchTime}
	version := storage.LatestSchemaVersion()
	bundle, _ := export(t, newDB(t, good))
	data, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	cut := filepath.Join(t.TempDir(), "cut")
	if err := os.WriteFile(cut, data[:len(data)-20], 0o600); err != nil {
		t.Fatal(err)
	}
	with := func(statement string) string {
		db := newDB(t, good)
		execSQL(t, db, statement)
		return rawBundle(t, db, version)
	}
	text := filepath.Join(t.TempDir(), "text")
	if err := os.WriteFile(text, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}

	db := newDB(t, map[string]time.Time{"osv-direct/Go": fetchTime.Add(-time.Hour)})
	before, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	// The lock file stays, but a bundle that cannot be opened fails before it.
	first, err := AcquireLock(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Unlock(); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		bundle, sum string
		want        error
	}{
		"other checksum":       {bundle, strings.Repeat("0", 64), ErrChecksum},
		"cut":                  {cut, "", dbbundle.ErrInvalid},
		"trigger":              {with("CREATE TRIGGER t AFTER INSERT ON source_freshness BEGIN DELETE FROM advisories; END"), "", storage.ErrForeignSchema},
		"not a database":       {rawBundle(t, text, version), "", storage.ErrCorrupt},
		"newer schema":         {rawBundle(t, newDB(t, good), version+1), "", storage.ErrSchemaVersion},
		"other schema version": {rawBundle(t, newDB(t, good), version-1), "", dbbundle.ErrInvalid},
		"fetched in the future": {rawBundle(t, newDB(t, map[string]time.Time{
			"osv-direct/Go": fetchTime.Add(2 * time.Hour)}), version), "", ErrFetchTime},
		"no source":          {rawBundle(t, newDB(t, nil), version), "", ErrFetchTime},
		"terminal sequences": {rawBundle(t, newDB(t, map[string]time.Time{"osv-direct/Go\x1b[2J": fetchTime}), version), "", dbbundle.ErrInvalid},
		"invalid time":       {with("UPDATE source_freshness SET fetched_at = 'yesterday'"), "", nil},
		"directory":          {t.TempDir(), "", ErrNotFile},
		"missing":            {filepath.Join(t.TempDir(), "none"), "", fs.ErrNotExist},
	} {
		_, err := Import(context.Background(), ImportOptions{
			Bundle: tt.bundle, Path: db, SHA256: tt.sum, AllowOlder: true, Now: at(fetchTime.Add(time.Hour)),
		})
		if err == nil || tt.want != nil && !errors.Is(err, tt.want) {
			t.Errorf("%s: error %v, want %v", name, err, tt.want)
		}
		reason, _ := exitcode.ReasonOf(err)
		if name != "directory" && name != "missing" && reason != domain.ReasonDBUnverified {
			t.Errorf("%s: reason %s", name, reason)
		}
		if after, _ := os.ReadFile(db); !bytes.Equal(before, after) {
			t.Fatalf("%s: the database was changed", name)
		}
		onlyFiles(t, db, storage.FileName, storage.FileName+".lock")
	}

	canceled, cancel := context.WithCancel(context.Background())
	_, err = Import(canceled, ImportOptions{Bundle: bundle, Path: db, Now: at(fetchTime.Add(time.Hour)), OnStep: func(s Step) {
		if s == StepCheck {
			cancel()
		}
	}})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
	onlyFiles(t, db, storage.FileName, storage.FileName+".lock")

	l, err := AcquireLock(db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Unlock() }()
	if _, err := Import(context.Background(), ImportOptions{Bundle: bundle, Path: db}); !errors.Is(err, storage.ErrLocked) {
		t.Errorf("during an update: %v", err)
	}
}

// TestImportMigrates: a bundle of an older antguard is converted.
func TestImportMigrates(t *testing.T) {
	const older = 202612250200
	db := newDB(t, map[string]time.Time{"osv-direct/Go": fetchTime})
	st, err := storage.Open(context.Background(), db, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(st.MigrateDownTo(context.Background(), older), st.Close()); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), storage.FileName)
	rep, err := Import(context.Background(), ImportOptions{Bundle: rawBundle(t, db, older), Path: target, Now: at(fetchTime)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Database.SchemaVersion != older || rep.Metadata.SchemaVersion != storage.LatestSchemaVersion() || !sources(t, target)["osv-direct/Go"].Equal(fetchTime) {
		t.Errorf("report %+v", rep)
	}
}

func TestExportRefuses(t *testing.T) {
	db := newDB(t, map[string]time.Time{"osv-direct/Go": fetchTime})
	refused := errors.New("refused")
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	for name, tt := range map[string]struct {
		opts ExportOptions
		want error
	}{
		"existing file": {ExportOptions{Path: db, Output: existing}, ErrExists},
		"no directory":  {ExportOptions{Path: db, Output: filepath.Join(dir, "none", "out")}, ErrNoDirectory},
		"no database":   {ExportOptions{Path: db + ".none", Output: out}, storage.ErrMissing},
		"no source":     {ExportOptions{Path: newDB(t, nil), Output: out}, ErrFetchTime},
		"not accepted":  {ExportOptions{Path: db, Output: out, Accept: func(storage.Metadata) error { return refused }}, refused},
	} {
		if _, err := Export(context.Background(), tt.opts); !errors.Is(err, tt.want) {
			t.Errorf("%s: error %v, want %v", name, err, tt.want)
		}
		onlyFiles(t, out, "existing")
	}
	onlyFiles(t, db, storage.FileName)
}

func TestBuild(t *testing.T) {
	ctx := context.Background()
	b := osvWithAliases(t)
	f := kevtest.NewFeed(t, kevtest.Catalog("2026-01-02T03:04:05.678Z", kevtest.Entry(1, "Known")))
	path := filepath.Join(t.TempDir(), storage.FileName)
	build := func(replace bool) (*BuildReport, error) {
		return Build(ctx, BuildOptions{
			Path: path, Replace: replace, Ecosystems: []domain.Ecosystem{"Go"}, OSV: provider(t, b.URL), KEV: kevProvider(t, f.URL),
		})
	}
	// Nothing appears unless every source was imported.
	f.Fail.Store(1000)
	if _, err := build(false); err == nil {
		t.Fatal("no error without the KEV catalog")
	} else if reason, _ := exitcode.ReasonOf(err); reason != domain.ReasonDBUpdateFailed {
		t.Errorf("reason %s", reason)
	}
	onlyFiles(t, path, storage.FileName+".lock")

	f.Fail.Store(0)
	rep, err := build(false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Advisories != 1 || rep.KEV.Coverage.Mapped != 1 || len(rep.Archives) != 1 || len(sources(t, path)) != 2 {
		t.Errorf("report %+v", rep)
	}
	if _, err := build(false); !errors.Is(err, ErrExists) {
		t.Errorf("existing file: %v", err)
	}
	// A rebuild keeps nothing of the old database.
	b.SetArchive("Go", osvtest.Zip(t, osvtest.Record("TEST-0002", "Go", "example.invalid/other", "2026-01-01T00:00:00Z")))
	if rep, err := build(true); err != nil || rep.Advisories != 1 || rep.KEV.Coverage.Mapped != 0 {
		t.Errorf("rebuild: %+v, %v", rep, err)
	}
}
