// SPDX-License-Identifier: AGPL-3.0-or-later

package dbupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ihfans/AntTechGuardian/internal/dbbundle"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/freshness"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// Errors of [Export] and [Import], next to those of internal/dbbundle and
// internal/storage.
var (
	// ErrChecksum means a bundle does not have the expected SHA-256.
	ErrChecksum = errors.New("the SHA-256 of the bundle is not the expected one")
	// ErrFetchTime means a source has no fetch time or one in the future,
	// or that there is no source at all, so the age of the data is unknown.
	ErrFetchTime = errors.New("the age of the data cannot be determined")
	// ErrNotFile means a bundle is not a regular file.
	ErrNotFile = errors.New("not a regular file")
	// ErrNoDirectory means the directory for a bundle does not exist.
	ErrNoDirectory = errors.New("the directory does not exist")
)

// maxText bounds each text that describes the data, such as a source name.
const maxText = 4096

// Step is a part of an export or import that can take a while.
type Step string

// Steps.
const (
	StepCopy     Step = "copy"
	StepCompress Step = "compress"
	StepHash     Step = "hash"
	StepUnpack   Step = "unpack"
	StepCheck    Step = "check"
)

// ExportOptions configure [Export].
type ExportOptions struct {
	// Path is the database to export. It is only read.
	Path string
	// Output is the bundle to create. It must not exist.
	Output string
	// Accept, if set, sees the database before the bundle is written; its
	// error ends the export.
	Accept func(storage.Metadata) error
	// Now returns the current time; nil means [time.Now].
	Now func() time.Time
	// OnStep, if set, is called when a step starts.
	OnStep func(Step)
}

// ExportReport describes a written bundle.
type ExportReport struct {
	// Path is the bundle.
	Path string
	// SHA256 is the checksum of the bundle.
	SHA256     string
	SizeBytes  int64
	Database   dbbundle.Database
	Metadata   storage.Metadata
	Advisories int64
	Duration   time.Duration
}

// Export writes the database at opts.Path into a bundle. The copy in the
// bundle has passed the checks that [Import] makes. On error there is no
// bundle.
func Export(ctx context.Context, opts ExportOptions) (_ *ExportReport, err error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	start := opts.Now()
	step := stepper(opts.OnStep)
	path, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, err
	}
	output, err := filepath.Abs(opts.Output)
	if err != nil {
		return nil, err
	}
	if err := MustNotExist(output); err != nil {
		return nil, err
	}
	if fi, err := os.Stat(filepath.Dir(output)); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("%w: %s", ErrNoDirectory, filepath.Dir(output))
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, exitcode.New(domain.ReasonDBMissing, fmt.Errorf("%w: %s", storage.ErrMissing, path))
		}
		return nil, err
	}

	step(StepCopy)
	snapshot, err := tempName(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer removeDB(snapshot)
	if err := storage.Snapshot(ctx, path, snapshot); err != nil {
		return nil, err
	}
	step(StepCheck)
	version, err := storage.VerifyUntrusted(ctx, snapshot)
	if err != nil {
		return nil, err
	}
	rep := &ExportReport{Path: output}
	if rep.Metadata, rep.Advisories, err = describe(ctx, snapshot, storage.Options{ReadOnly: true}); err != nil {
		return nil, err
	}
	if err := checkFetchTimes(rep.Metadata.Sources, opts.Now()); err != nil {
		return nil, err
	}
	if opts.Accept != nil {
		if err := opts.Accept(rep.Metadata); err != nil {
			return nil, err
		}
	}

	step(StepCompress)
	db, err := os.Open(snapshot) // #nosec G304 -- the copy made above
	if err != nil {
		return nil, err
	}
	defer db.Close()
	out, err := createTemp(filepath.Dir(output), ".antguard-bundle-")
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = out.Close()
		if err != nil {
			_ = os.Remove(out.Name())
		}
	}()
	if rep.Database, rep.SHA256, err = dbbundle.Write(ctx, out, db, version); err != nil {
		return nil, err
	}
	fi, err := out.Stat()
	if err != nil {
		return nil, err
	}
	rep.SizeBytes = fi.Size()
	if err := errors.Join(out.Sync(), out.Close()); err != nil {
		return nil, err
	}
	if err := MustNotExist(output); err != nil {
		return nil, err
	}
	if err := os.Rename(out.Name(), output); err != nil {
		return nil, err
	}
	rep.Duration = opts.Now().Sub(start)
	return rep, nil
}

// ImportOptions configure [Import].
type ImportOptions struct {
	// Bundle is the bundle file.
	Bundle string
	// Path is the database to create or replace.
	Path string
	// SHA256, if set, is the expected checksum of the bundle, compared
	// before anything in the bundle is read.
	SHA256 string
	// AllowOlder permits what [OlderError] reports.
	AllowOlder bool
	// Now returns the current time; nil means [time.Now].
	Now func() time.Time
	// OnStep, if set, is called when a step starts.
	OnStep func(Step)
	// Lock is the update lock of Path, held by the caller; nil makes Import
	// take it itself.
	Lock *storage.Lock
}

// ImportReport describes a completed import.
type ImportReport struct {
	// Path is the database.
	Path string
	// SHA256 is the checksum of the bundle.
	SHA256   string
	Database dbbundle.Database
	Metadata storage.Metadata
	// Replaced is set when there was a database before.
	Replaced bool
	// Older says what AllowOlder permitted; nil if it was not needed.
	Older      *OlderError
	Advisories int64
	SizeBytes  int64
	Duration   time.Duration
}

// OlderSource is a source for which the current database is ahead of the
// bundle.
type OlderSource struct {
	Source string
	// Current and Bundle are the fetch times. Bundle is zero when the
	// bundle does not have the source.
	Current, Bundle time.Time
}

// OlderError means that an import would lose newer data, or that this
// cannot be ruled out.
type OlderError struct {
	Sources []OlderSource
	// Unreadable is set, instead of Sources, when the current database
	// cannot be read.
	Unreadable error
}

func (e *OlderError) Error() string {
	if e.Unreadable != nil {
		return fmt.Sprintf("the current database cannot be compared with the bundle: %v", e.Unreadable)
	}
	var names []string
	for _, s := range e.Sources {
		names = append(names, s.Source)
	}
	return "the current database has newer data than the bundle: " + strings.Join(names, ", ")
}

// Import replaces the database at opts.Path with the one in a bundle. The
// bundle is unpacked next to the database, checked, and renamed over it at
// the end; on error the database is unchanged.
//
// The times at which the sources were fetched stay as they are in the
// bundle, and so does the time of the last update: importing old data does
// not make it look fresh.
//
// Problems of the bundle have the reason [domain.ReasonDBUnverified], an
// [OlderError] has [domain.ReasonDBUpdateFailed].
func Import(ctx context.Context, opts ImportOptions) (_ *ImportReport, err error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	start := opts.Now()
	step := stepper(opts.OnStep)
	path, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, err
	}
	bundle, size, err := openBundle(opts.Bundle)
	if err != nil {
		return nil, err
	}
	defer bundle.Close()
	if opts.Lock == nil {
		l, err := AcquireLock(path)
		if err != nil {
			return nil, err
		}
		defer func() { _ = l.Unlock() }()
	} else if opts.Lock.Path() != path {
		return nil, fmt.Errorf("lock for %s does not cover %s", opts.Lock.Path(), path)
	}
	if opts.SHA256 != "" {
		step(StepHash)
		got, err := dbbundle.Sum(ctx, bundle)
		if err != nil {
			return nil, err
		}
		if got != opts.SHA256 {
			return nil, unverified(fmt.Errorf("%w: it is %s", ErrChecksum, got))
		}
		if _, err := bundle.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
	}

	step(StepUnpack)
	tmp, err := createTemp(filepath.Dir(path), ".vulndb-import-")
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = tmp.Close()
		if err != nil {
			removeDB(tmp.Name())
		}
	}()
	rep := &ImportReport{Path: path}
	manifest, sum, err := dbbundle.Extract(ctx, bundle, size, tmp, func(m dbbundle.Manifest) error {
		if v := m.Database.SchemaVersion; v > storage.LatestSchemaVersion() {
			return fmt.Errorf("%w: database has version %d, newer than %d supported by this antguard", storage.ErrSchemaVersion, v, storage.LatestSchemaVersion())
		}
		return nil
	})
	if err != nil {
		return nil, bundleError(err)
	}
	if opts.SHA256 != "" && sum != opts.SHA256 {
		return nil, unverified(fmt.Errorf("%w: the file changed while it was read", ErrChecksum))
	}
	rep.SHA256, rep.Database = sum, manifest.Database
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return nil, err
	}

	step(StepCheck)
	version, err := storage.VerifyUntrusted(ctx, tmp.Name())
	if err != nil {
		return nil, err
	}
	if version != manifest.Database.SchemaVersion {
		return nil, unverified(fmt.Errorf("%w: the schema version differs from the manifest", dbbundle.ErrInvalid))
	}
	// Opening it for writing migrates an older schema.
	if rep.Metadata, rep.Advisories, err = describe(ctx, tmp.Name(), storage.Options{}); err != nil {
		return nil, unverifiedUnless(ctx, err)
	}
	if err := checkFetchTimes(rep.Metadata.Sources, opts.Now()); err != nil {
		return nil, err
	}

	older, replaced := compare(ctx, path, rep.Metadata.Sources)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if older != nil && !opts.AllowOlder {
		return nil, exitcode.New(domain.ReasonDBUpdateFailed, older)
	}
	rep.Older, rep.Replaced = older, replaced
	if err := replace(ctx, tmp.Name(), path); err != nil {
		return nil, err
	}
	if fi, err := os.Stat(path); err == nil {
		rep.SizeBytes = fi.Size()
	}
	rep.Duration = opts.Now().Sub(start)
	return rep, nil
}

// openBundle opens a regular file. The check comes first, because opening
// a named pipe would wait for a writer.
func openBundle(name string) (*os.File, int64, error) {
	fi, err := os.Stat(name)
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%w: %s", ErrNotFile, name)
	}
	f, err := os.Open(name) // #nosec G304 -- the file the user named
	if err != nil {
		return nil, 0, err
	}
	if fi, err = f.Stat(); err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

// compare returns what the database at path has that the sources of a
// bundle do not have or have in an older state, nil if nothing, and whether
// there is a database. The comparison is per source, because a bundle can
// be newer for one and older for another.
func compare(ctx context.Context, path string, bundle []storage.SourceFreshness) (_ *OlderError, exists bool) {
	current, err := storage.SourcesOf(ctx, path)
	if errors.Is(err, storage.ErrMissing) {
		return nil, false
	}
	if err != nil {
		return &OlderError{Unreadable: err}, true
	}
	fetched := map[string]time.Time{}
	for _, s := range bundle {
		fetched[s.Source] = s.FetchedAt
	}
	var older []OlderSource
	for _, s := range current {
		if t := fetched[s.Source]; t.Before(s.FetchedAt) {
			older = append(older, OlderSource{Source: s.Source, Current: s.FetchedAt, Bundle: t})
		}
	}
	if older == nil {
		return nil, true
	}
	return &OlderError{Sources: older}, true
}

// checkFetchTimes refuses data whose age cannot be known. Besides, a bundle
// dated in the future would make every later one look older.
func checkFetchTimes(sources []storage.SourceFreshness, now time.Time) error {
	if len(sources) == 0 {
		return unverified(fmt.Errorf("%w: the database records no source", ErrFetchTime))
	}
	for _, s := range sources {
		if s.FetchedAt.IsZero() || s.FetchedAt.After(now.Add(freshness.ClockSkew)) {
			return unverified(fmt.Errorf("%w: %s was fetched at %s, and it is %s now", ErrFetchTime,
				s.Source, s.FetchedAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339)))
		}
	}
	return nil
}

// describe opens the database at path, closes it again and returns its
// metadata and the number of advisories.
func describe(ctx context.Context, path string, opts storage.Options) (meta storage.Metadata, advisories int64, err error) {
	st, err := storage.Open(ctx, path, opts)
	if err != nil {
		return meta, 0, err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	if meta, err = st.Metadata(ctx); err != nil {
		return meta, 0, err
	}
	if err := checkText(ctx, st, meta); err != nil {
		return meta, 0, err
	}
	advisories, err = st.CountAdvisories(ctx)
	return meta, advisories, err
}

// checkText refuses descriptions of the data that could not come from
// antguard: they are printed on terminals, where control characters are
// commands.
func checkText(ctx context.Context, st *storage.Store, meta storage.Metadata) error {
	var texts []string
	for _, s := range meta.Sources {
		texts = append(texts, s.Source, s.Origin)
	}
	for _, l := range meta.Licenses {
		texts = append(texts, l.Source, l.License, l.Attribution, l.URL)
	}
	cat, _, err := st.KEVCatalog(ctx)
	if err != nil {
		return err
	}
	texts = append(texts, cat.Version, cat.Title, cat.URL)
	releases, err := st.ReleaseCoverages(ctx)
	if err != nil {
		return err
	}
	for _, r := range releases {
		texts = append(texts, r.Ecosystem, r.Source)
	}
	for _, text := range texts {
		if len(text) > maxText || !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return unverified(fmt.Errorf("%w: %.60q in the description of the data", dbbundle.ErrInvalid, text))
		}
	}
	return nil
}

// bundleError adds the reason to errors about the bundle, not to those of
// writing the unpacked file.
func bundleError(err error) error {
	for _, target := range []error{dbbundle.ErrInvalid, dbbundle.ErrTooLarge, dbbundle.ErrNewerFormat, dbbundle.ErrSigned, storage.ErrSchemaVersion} {
		if errors.Is(err, target) {
			return unverified(err)
		}
	}
	return err
}

func unverified(err error) error { return exitcode.New(domain.ReasonDBUnverified, err) }

func unverifiedUnless(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if withReason := (*exitcode.Error)(nil); errors.As(err, &withReason) {
		return err
	}
	return unverified(err)
}

func stepper(f func(Step)) func(Step) {
	if f == nil {
		return func(Step) {}
	}
	return f
}

// createTemp creates a file with an unused name in dir. Unlike
// [os.CreateTemp] it leaves the permissions to the umask, because the file
// is renamed into its place and holds public data that other users of the
// machine may read.
func createTemp(dir, prefix string) (*os.File, error) {
	for attempt := 0; ; attempt++ {
		name := filepath.Join(dir, fmt.Sprintf("%s%d-%d", prefix, os.Getpid(), time.Now().UnixNano()))
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G302 G304 -- see above
		if err == nil || !errors.Is(err, os.ErrExist) || attempt == 100 {
			return f, err
		}
	}
}

// removeDB removes a temporary database and what SQLite puts next to it.
func removeDB(path string) {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		_ = os.Remove(path + suffix)
	}
}
