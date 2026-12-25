// SPDX-License-Identifier: AGPL-3.0-or-later

// Package dbbundle reads and writes the offline bundle: one file that
// carries the vulnerability database to a machine without network access.
//
// A bundle is a gzip-compressed tar archive with exactly two regular files,
// in this order:
//
//	manifest.json   format, format version, and the size, schema version and
//	                SHA-256 of the database ([Manifest])
//	vulndb.sqlite   the database
//
// Names that start with "tuf/", between the two, are reserved for signed
// metadata. This version writes none and refuses a bundle that has some,
// because it could not verify it.
//
// The checksum in the manifest finds damage. It does not prove where the
// bundle comes from: whoever changes the database can change the checksum
// too. The bundle records no export time, so the same database gives the
// same bytes, and nobody can mistake the export time for the age of the
// data, which is stored in the database.
//
// [Extract] treats the bundle as hostile. It accepts only what [Write]
// produces, writes only to the writer it is given (names in the archive are
// compared, never used as paths) and bounds the size of the output.
package dbbundle

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"time"
)

const (
	// FormatName identifies the format in the manifest.
	FormatName = "antguard-db-bundle"
	// FormatVersion is the version that this package reads and writes.
	FormatVersion = 1

	// ManifestName is the name of the first file.
	ManifestName = "manifest.json"
	// DatabaseName is the name of the second file.
	DatabaseName = "vulndb.sqlite"
	// SignedMetadataPrefix starts the names reserved for signed metadata.
	SignedMetadataPrefix = "tuf/"

	// maxManifestSize is far above the size of a real manifest.
	maxManifestSize = 16 << 10
	// MaxDatabaseSize bounds the unpacked database.
	MaxDatabaseSize = 64 << 30
	// A database may be maxRatio times as large as the bundle (real ones are
	// about 5 times as large), and always as large as alwaysAllowed: a
	// nearly empty database compresses much better.
	maxRatio      = 100
	alwaysAllowed = 16 << 20
)

// Errors reported by [Extract]. Use [errors.Is] to test for them.
var (
	// ErrInvalid means the file is not a bundle, or a damaged one.
	ErrInvalid = errors.New("not a valid database bundle")
	// ErrTooLarge means the bundle unpacks to more than is accepted.
	ErrTooLarge = errors.New("the database in the bundle is too large")
	// ErrNewerFormat means a newer antguard wrote the bundle.
	ErrNewerFormat = errors.New("the bundle has a newer format than this antguard can read")
	// ErrSigned means the bundle has signed metadata, which this version
	// cannot verify.
	ErrSigned = errors.New("the bundle has signed metadata that this antguard cannot verify")
)

// Manifest describes the content of a bundle.
type Manifest struct {
	Format        string   `json:"format"`
	FormatVersion int      `json:"format_version"`
	Database      Database `json:"database"`
}

// Database describes the database in a bundle.
type Database struct {
	SchemaVersion int64 `json:"schema_version"`
	SizeBytes     int64 `json:"size_bytes"`
	// SHA256 is the lower case hexadecimal checksum of the file.
	SHA256 string `json:"sha256"`
}

func (m Manifest) encode() ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	return append(b, '\n'), err
}

// parseManifest accepts exactly the bytes that encode writes. That rules
// out unknown, repeated and differently spelled fields in one step.
func parseManifest(data []byte) (Manifest, error) {
	var m Manifest
	// The version decides about everything else, so it comes first.
	var head struct {
		Format        string `json:"format"`
		FormatVersion int    `json:"format_version"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return m, fmt.Errorf("%w: manifest: %w", ErrInvalid, err)
	}
	if head.Format != FormatName {
		return m, fmt.Errorf("%w: manifest: unknown format %q", ErrInvalid, head.Format)
	}
	if head.FormatVersion > FormatVersion {
		return m, fmt.Errorf("%w (version %d, supported is %d)", ErrNewerFormat, head.FormatVersion, FormatVersion)
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, fmt.Errorf("%w: manifest: %w", ErrInvalid, err)
	}
	canonical, err := m.encode()
	if err != nil || !bytes.Equal(canonical, data) {
		return m, fmt.Errorf("%w: manifest: unexpected content", ErrInvalid)
	}
	sum, err := ParseSHA256(m.Database.SHA256)
	if err != nil || sum != m.Database.SHA256 || m.FormatVersion != FormatVersion ||
		m.Database.SizeBytes <= 0 || m.Database.SchemaVersion <= 0 {
		return m, fmt.Errorf("%w: manifest: invalid value", ErrInvalid)
	}
	return m, nil
}

// ParseSHA256 checks that s is a SHA-256 in hexadecimal and returns it in
// lower case.
func ParseSHA256(s string) (string, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return "", errors.New("not a SHA-256 checksum: expected 64 hexadecimal digits")
	}
	return hex.EncodeToString(b), nil
}

// Write writes a bundle with the database that db reads from its start to
// w. It returns the description of the database and the SHA-256 of the
// whole bundle. db is read twice and must not change in between.
func Write(ctx context.Context, w io.Writer, db io.ReadSeeker, schemaVersion int64) (Database, string, error) {
	fail := func(err error) (Database, string, error) { return Database{}, "", err }
	dbSum := sha256.New()
	size, err := io.Copy(dbSum, ctxReader{ctx, db})
	if err != nil {
		return fail(err)
	}
	if size > MaxDatabaseSize {
		return fail(ErrTooLarge)
	}
	if _, err := db.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	info := Database{SchemaVersion: schemaVersion, SizeBytes: size, SHA256: sum(dbSum)}
	manifest, err := Manifest{Format: FormatName, FormatVersion: FormatVersion, Database: info}.encode()
	if err != nil {
		return fail(err)
	}

	total := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(w, total)) // No name and no time in the header.
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(header(ManifestName, int64(len(manifest)))); err != nil {
		return fail(err)
	}
	if _, err := tw.Write(manifest); err != nil {
		return fail(err)
	}
	if err := tw.WriteHeader(header(DatabaseName, size)); err != nil {
		return fail(err)
	}
	again := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tw, again), ctxReader{ctx, db}); err != nil {
		return fail(err)
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		return fail(err)
	}
	if sum(again) != info.SHA256 {
		return fail(errors.New("the database changed while the bundle was written"))
	}
	return info, sum(total), nil
}

// header describes a file without anything that differs between two exports
// of the same database.
func header(name string, size int64) *tar.Header {
	return &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: size, Mode: 0o644, ModTime: time.Unix(0, 0)}
}

// Extract reads the bundle r, a file of bundleSize bytes, and writes the
// database in it to dst. accept, if set, sees the manifest before anything
// is written, and its error ends the extraction. Extract returns the
// manifest and the SHA-256 of the whole bundle.
//
// dst holds unverified data until Extract returns without an error. The
// content of the database is not checked here. Errors of dst and accept are
// returned as they are; a problem with the bundle matches one of the errors
// of this package.
func Extract(ctx context.Context, r io.Reader, bundleSize int64, dst io.Writer, accept func(Manifest) error) (Manifest, string, error) {
	fail := func(err error) (Manifest, string, error) {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return Manifest{}, "", err
	}
	invalid := func(err error) (Manifest, string, error) { return fail(fmt.Errorf("%w: %w", ErrInvalid, err)) }

	total := sha256.New()
	in := bufio.NewReaderSize(io.TeeReader(ctxReader{ctx, r}, total), 1<<16)
	gz, err := gzip.NewReader(in)
	if err != nil {
		return invalid(err)
	}
	gz.Multistream(false)
	tr := tar.NewReader(gz)

	hdr, err := nextFile(tr, ManifestName)
	if err != nil {
		return fail(err)
	}
	if hdr.Size > maxManifestSize {
		return invalid(errors.New("the manifest is too large"))
	}
	data, err := io.ReadAll(tr)
	if err != nil {
		return invalid(err)
	}
	m, err := parseManifest(data)
	if err != nil {
		return fail(err)
	}
	if limit := min(MaxDatabaseSize, max(alwaysAllowed, bundleSize*maxRatio)); m.Database.SizeBytes > limit {
		return fail(fmt.Errorf("%w: %d bytes in a bundle of %d bytes", ErrTooLarge, m.Database.SizeBytes, bundleSize))
	}
	if accept != nil {
		if err := accept(m); err != nil {
			return fail(err)
		}
	}

	hdr, err = nextFile(tr, DatabaseName)
	if err != nil {
		return fail(err)
	}
	if hdr.Size != m.Database.SizeBytes {
		return invalid(errors.New("the size of the database differs from the manifest"))
	}
	dbSum := sha256.New()
	out := &errWriter{w: io.MultiWriter(dst, dbSum)}
	n, err := io.Copy(out, tr) // #nosec G110 -- at most hdr.Size bytes, which was compared with the limit
	if out.err != nil {
		return fail(out.err)
	}
	if err != nil {
		return invalid(err)
	}
	if n != m.Database.SizeBytes || sum(dbSum) != m.Database.SHA256 {
		return invalid(errors.New("the checksum of the database differs from the manifest"))
	}
	if err := atEnd(tr, gz, in); err != nil {
		return invalid(err)
	}
	return m, sum(total), nil
}

// nextFile returns the next entry, which must be the regular file name.
func nextFile(tr *tar.Reader, name string) (*tar.Header, error) {
	hdr, err := tr.Next()
	if errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: %s is missing", ErrInvalid, name)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if strings.HasPrefix(hdr.Name, SignedMetadataPrefix) {
		return nil, ErrSigned
	}
	if hdr.Name != name || hdr.Typeflag != tar.TypeReg || hdr.Linkname != "" {
		return nil, fmt.Errorf("%w: unexpected entry %q, expected the file %s", ErrInvalid, hdr.Name, name)
	}
	for key := range hdr.PAXRecords {
		// "size" describes a file above 8 GiB. Sparse files, which expand
		// to more than the archive holds, are described by other keys.
		if key != "size" {
			return nil, fmt.Errorf("%w: unexpected attribute %q", ErrInvalid, key)
		}
	}
	return hdr, nil
}

// atEnd checks that nothing follows the database, which also makes gzip
// compare its checksum and the caller's hash cover the whole file.
func atEnd(tr *tar.Reader, gz, in io.Reader) error {
	switch _, err := tr.Next(); {
	case err == nil:
		return errors.New("unexpected entry after the database")
	case !errors.Is(err, io.EOF):
		return err
	}
	for _, r := range []io.Reader{gz, in} {
		n, err := io.CopyN(io.Discard, r, 1)
		if n > 0 {
			return errors.New("unexpected data at the end")
		}
		if !errors.Is(err, io.EOF) {
			return err
		}
	}
	return nil
}

func sum(h hash.Hash) string { return hex.EncodeToString(h.Sum(nil)) }

// Sum returns the SHA-256 of everything r returns.
func Sum(ctx context.Context, r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, ctxReader{ctx, r}); err != nil {
		return "", err
	}
	return sum(h), nil
}

// ctxReader stops reading when ctx is done.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// errWriter remembers the error of w, to tell it from one of the reader.
type errWriter struct {
	w   io.Writer
	err error
}

func (w *errWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	w.err = err
	return n, err
}
