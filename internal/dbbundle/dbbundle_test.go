// SPDX-License-Identifier: AGPL-3.0-or-later

package dbbundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

func bundleOf(t testing.TB, db string) []byte {
	t.Helper()
	var b bytes.Buffer
	info, sum, err := Write(ctx, &b, strings.NewReader(db), 7)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := Sum(ctx, bytes.NewReader(b.Bytes())); got != sum {
		t.Fatalf("reported checksum %s, actual %s", sum, got)
	}
	if info.SizeBytes != int64(len(db)) || info.SchemaVersion != 7 {
		t.Fatalf("info = %+v", info)
	}
	return b.Bytes()
}

func extract(data []byte) (string, error) {
	var out bytes.Buffer
	_, _, err := Extract(ctx, bytes.NewReader(data), int64(len(data)), &out, nil)
	return out.String(), err
}

func TestRoundTrip(t *testing.T) {
	db := strings.Repeat("content ", 100_000)
	data := bundleOf(t, db)
	if !bytes.Equal(data, bundleOf(t, db)) {
		t.Error("two bundles of one database differ")
	}
	var out bytes.Buffer
	accepted := false
	m, sum, err := Extract(ctx, bytes.NewReader(data), int64(len(data)), &out, func(m Manifest) error {
		accepted = out.Len() == 0 && m.Database.SchemaVersion == 7
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := Sum(ctx, bytes.NewReader(data))
	if out.String() != db || !accepted || sum != want || m.Database.SizeBytes != int64(len(db)) {
		t.Errorf("accepted %v, sum %s, manifest %+v", accepted, sum, m)
	}
}

type entry struct {
	hdr  tar.Header
	body string
}

func file(name, body string) entry {
	return entry{tar.Header{Typeflag: tar.TypeReg, Name: name, Size: int64(len(body)), Mode: 0o644}, body}
}

func archive(t testing.TB, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		if err := tw.WriteHeader(&e.hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// manifestOf returns the manifest of a bundle with db.
func manifestOf(t testing.TB, db string) string {
	t.Helper()
	sum, err := Sum(ctx, strings.NewReader(db))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Manifest{Format: FormatName, FormatVersion: FormatVersion, Database: Database{SchemaVersion: 7, SizeBytes: int64(len(db)), SHA256: sum}}.encode()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestExtractRefuses(t *testing.T) {
	const db = "the database"
	manifest := manifestOf(t, db)
	good := archive(t, file(ManifestName, manifest), file(DatabaseName, db))
	if out, err := extract(good); err != nil || out != db {
		t.Fatalf("the reference bundle: %q, %v", out, err)
	}
	change := func(old, replacement string) []byte {
		t.Helper()
		m := strings.Replace(manifest, old, replacement, 1)
		if m == manifest {
			t.Fatalf("%q is not in the manifest", old)
		}
		return archive(t, file(ManifestName, m), file(DatabaseName, db))
	}
	link := func(typ byte) entry {
		return entry{hdr: tar.Header{Typeflag: typ, Name: DatabaseName, Linkname: "/etc/passwd"}}
	}
	pax := file(DatabaseName, db)
	pax.hdr.PAXRecords = map[string]string{"comment": "x"}
	pax.hdr.Format = tar.FormatPAX
	badCRC := bytes.Clone(good)
	badCRC[len(badCRC)-5] ^= 1

	for name, tt := range map[string]struct {
		data []byte
		want error
	}{
		"empty file":              {nil, ErrInvalid},
		"plain database":          {[]byte("SQLite format 3\x00"), ErrInvalid},
		"empty archive":           {archive(t), ErrInvalid},
		"no manifest":             {archive(t, file(DatabaseName, db)), ErrInvalid},
		"no database":             {archive(t, file(ManifestName, manifest)), ErrInvalid},
		"wrong order":             {archive(t, file(DatabaseName, db), file(ManifestName, manifest)), ErrInvalid},
		"parent directory":        {archive(t, file(ManifestName, manifest), file("../"+DatabaseName, db)), ErrInvalid},
		"absolute path":           {archive(t, file(ManifestName, manifest), file("/tmp/"+DatabaseName, db)), ErrInvalid},
		"other spelling":          {archive(t, file(ManifestName, manifest), file("./"+DatabaseName, db)), ErrInvalid},
		"symbolic link":           {archive(t, file(ManifestName, manifest), link(tar.TypeSymlink)), ErrInvalid},
		"hard link":               {archive(t, file(ManifestName, manifest), link(tar.TypeLink)), ErrInvalid},
		"device":                  {archive(t, file(ManifestName, manifest), link(tar.TypeChar)), ErrInvalid},
		"directory":               {archive(t, file(ManifestName, manifest), entry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: DatabaseName}}), ErrInvalid},
		"extended attribute":      {archive(t, file(ManifestName, manifest), pax), ErrInvalid},
		"third file":              {archive(t, file(ManifestName, manifest), file(DatabaseName, db), file("x", "x")), ErrInvalid},
		"second database":         {archive(t, file(ManifestName, manifest), file(DatabaseName, db), file(DatabaseName, db)), ErrInvalid},
		"data after the end":      {append(bytes.Clone(good), 0), ErrInvalid},
		"second gzip stream":      {append(bytes.Clone(good), good...), ErrInvalid},
		"wrong gzip checksum":     {badCRC, ErrInvalid},
		"other content":           {archive(t, file(ManifestName, manifest), file(DatabaseName, "THE database")), ErrInvalid},
		"longer content":          {archive(t, file(ManifestName, manifest), file(DatabaseName, db+"x")), ErrInvalid},
		"large manifest":          {archive(t, file(ManifestName, manifest+strings.Repeat(" ", maxManifestSize)), file(DatabaseName, db)), ErrInvalid},
		"manifest is not JSON":    {archive(t, file(ManifestName, "x"), file(DatabaseName, db)), ErrInvalid},
		"other format":            {change(FormatName, "other"), ErrInvalid},
		"unknown field":           {change(`"database"`, `"signature": "x", "database"`), ErrInvalid},
		"repeated field":          {change(`"format_version": 1`, `"format_version": 1, "format_version": 1`), ErrInvalid},
		"version 0":               {change(`"format_version": 1`, `"format_version": 0`), ErrInvalid},
		"schema version 0":        {change(`"schema_version": 7`, `"schema_version": 0`), ErrInvalid},
		"upper case checksum":     {archive(t, file(ManifestName, upperSum(manifest)), file(DatabaseName, db)), ErrInvalid},
		"newer format":            {change(`"format_version": 1`, `"format_version": 2, "new": {}`), ErrNewerFormat},
		"signed metadata":         {archive(t, file(ManifestName, manifest), file("tuf/root.json", "{}"), file(DatabaseName, db)), ErrSigned},
		"declares a huge size":    {change(fmt.Sprint(`"size_bytes": `, len(db)), `"size_bytes": 99999999999`), ErrTooLarge},
		"declares an endless one": {change(fmt.Sprint(`"size_bytes": `, len(db)), `"size_bytes": 9223372036854775807`), ErrTooLarge},
		"declares nothing":        {change(fmt.Sprint(`"size_bytes": `, len(db)), `"size_bytes": 0`), ErrInvalid},
	} {
		if _, err := extract(tt.data); !errors.Is(err, tt.want) {
			t.Errorf("%s: error %v, want %v", name, err, tt.want)
		}
	}
	for n := range good {
		if _, err := extract(good[:n]); !errors.Is(err, ErrInvalid) {
			t.Fatalf("cut to %d of %d bytes: error %v", n, len(good), err)
		}
	}
}

func upperSum(manifest string) string {
	i := strings.Index(manifest, `"sha256": "`) + len(`"sha256": "`)
	return manifest[:i] + strings.ToUpper(manifest[i:i+64]) + manifest[i+64:]
}

// TestExtractBomb: a database that expands far more than a real one is
// refused before anything is written.
func TestExtractBomb(t *testing.T) {
	data := bundleOf(t, strings.Repeat("\x00", alwaysAllowed+1))
	if ratio := alwaysAllowed / len(data); ratio <= maxRatio {
		t.Fatalf("the test needs a higher ratio than %d", ratio)
	}
	if out, err := extract(data); !errors.Is(err, ErrTooLarge) || out != "" {
		t.Errorf("wrote %d bytes, error %v", len(out), err)
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// TestExtractOtherErrors: errors that do not come from the bundle are
// returned as they are.
func TestExtractOtherErrors(t *testing.T) {
	data := bundleOf(t, "db")
	want := errors.New("disk full")
	if _, _, err := Extract(ctx, bytes.NewReader(data), 1000, failingWriter{want}, nil); !errors.Is(err, want) || errors.Is(err, ErrInvalid) {
		t.Errorf("writer: %v", err)
	}
	if _, _, err := Extract(ctx, bytes.NewReader(data), 1000, io.Discard, func(Manifest) error { return want }); !errors.Is(err, want) || errors.Is(err, ErrInvalid) {
		t.Errorf("accept: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := Extract(canceled, bytes.NewReader(data), 1000, io.Discard, nil); !errors.Is(err, context.Canceled) || errors.Is(err, ErrInvalid) {
		t.Errorf("canceled: %v", err)
	}
	if _, _, err := Write(canceled, io.Discard, strings.NewReader("db"), 7); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled write: %v", err)
	}
}

func TestParseSHA256(t *testing.T) {
	sum := strings.Repeat("aB", 32)
	if got, err := ParseSHA256(sum); err != nil || got != strings.ToLower(sum) {
		t.Errorf("%q, %v", got, err)
	}
	for _, s := range []string{"", sum[2:], sum + "00", "x" + sum[1:], " " + sum} {
		if _, err := ParseSHA256(s); err == nil {
			t.Errorf("%q is accepted", s)
		}
	}
}

// FuzzExtract: whatever is accepted has the checksum and size of its
// manifest and is what Write makes of the same database, except for the
// compression and unused header fields.
func FuzzExtract(f *testing.F) {
	good := bundleOf(f, "the database")
	f.Add(good)
	f.Add(good[:len(good)/2])
	f.Add(archive(f, file(ManifestName, manifestOf(f, "db")), file("tuf/root.json", "{}"), file(DatabaseName, "db")))
	f.Fuzz(func(t *testing.T, data []byte) {
		check(t, data)
	})
}

// FuzzExtractTar does the same behind the gzip layer, whose checksum stops
// most changes of FuzzExtract.
func FuzzExtractTar(f *testing.F) {
	for _, data := range [][]byte{bundleOf(f, "the database"), archive(f, file(ManifestName, manifestOf(f, "db")), file(DatabaseName, "xy"))} {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			f.Fatal(err)
		}
		plain, err := io.ReadAll(gz)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(plain)
	}
	f.Fuzz(func(t *testing.T, plain []byte) {
		var b bytes.Buffer
		gz, _ := gzip.NewWriterLevel(&b, gzip.NoCompression)
		_, _ = gz.Write(plain)
		_ = gz.Close()
		check(t, b.Bytes())
	})
}

func check(t *testing.T, data []byte) {
	t.Helper()
	timeout, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out bytes.Buffer
	m, sum, err := Extract(timeout, bytes.NewReader(data), int64(len(data)), &out, nil)
	if int64(out.Len()) > max(alwaysAllowed, int64(len(data))*maxRatio) {
		t.Fatalf("%d bytes became %d", len(data), out.Len())
	}
	if err != nil {
		for _, target := range []error{ErrInvalid, ErrTooLarge, ErrNewerFormat, ErrSigned} {
			if errors.Is(err, target) {
				return
			}
		}
		t.Fatalf("unexpected error %v", err)
	}
	dbSum, _ := Sum(ctx, bytes.NewReader(out.Bytes()))
	total, _ := Sum(ctx, bytes.NewReader(data))
	if dbSum != m.Database.SHA256 || int64(out.Len()) != m.Database.SizeBytes || total != sum {
		t.Fatalf("accepted with manifest %+v, checksum %s", m, sum)
	}
}

func FuzzParseManifest(f *testing.F) {
	f.Add([]byte(manifestOf(f, "db")))
	f.Add([]byte(`{"format":"antguard-db-bundle","format_version":2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := parseManifest(data)
		if err != nil {
			return
		}
		if again, err := m.encode(); err != nil || !bytes.Equal(again, data) || m.Format != FormatName || m.FormatVersion != FormatVersion {
			t.Fatalf("accepted %q as %+v", data, m)
		}
	})
}

// TestLargeDatabaseHeader: above 8 GiB the size moves to an extended
// attribute, which the reader has to accept.
func TestLargeDatabaseHeader(t *testing.T) {
	var b bytes.Buffer
	if err := tar.NewWriter(&b).WriteHeader(header(DatabaseName, 9<<30)); err != nil {
		t.Fatal(err)
	}
	hdr, err := nextFile(tar.NewReader(&b), DatabaseName)
	if err != nil || hdr.Size != 9<<30 || len(hdr.PAXRecords) == 0 {
		t.Errorf("header %+v, error %v", hdr, err)
	}
}
