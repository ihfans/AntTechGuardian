// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/archivehash"
	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// beforePackageHashes is the schema version before package hashes were stored.
const beforePackageHashes = 202612260143

func sha256Of(c string) archivehash.Digest {
	return archivehash.Digest{Algorithm: "sha256", Hex: strings.Repeat(c, 64)}
}

func rawWithHash(name, value string) string {
	return fmt.Sprintf(`{"affected":[{"package":{"ecosystem":"npm","name":%q},"database_specific":{"indicators":{"package_integrity":[{"filename":"f.tgz","hashes":{"sha256":%q}}]}}}]}`, name, value)
}

// found returns "advisory name" of the files with a digest.
func found(t *testing.T, s *Store, ds ...archivehash.Digest) []string {
	t.Helper()
	recs, err := s.ArchivesByDigest(t.Context(), ds)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		if r.Name != "f.tgz" || r.Ecosystem != domain.EcosystemNPM || r.Advisory.Provenance.Source == "" {
			t.Errorf("record %+v", r)
		}
		out = append(out, string(r.Advisory.ID)+" "+r.Package)
	}
	return out
}

// TestPackageHashes: the hashes of malicious packages are found by value, and
// a database from before they were stored gives the same answers.
func TestPackageHashes(t *testing.T) {
	ctx := t.Context()
	s, path := openTemp(t)
	a, b, c, d := sha256Of("a"), sha256Of("b"), sha256Of("c"), sha256Of("d")
	put(t, s, recordFrom(primarySource, "MAL-2026-1", "9"), rawWithHash("one", a.Hex))
	put(t, s, recordFrom(primarySource, "MAL-2026-2", "9"), rawWithHash("two", a.Hex))
	withdrawn := recordFrom(primarySource, "MAL-2026-3", "9")
	withdrawn.Withdrawn = time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	put(t, s, withdrawn, rawWithHash("gone", b.Hex))
	put(t, s, recordFrom(primarySource, "GHSA-2222-2222-2222", "9"), rawWithHash("harmless", c.Hex))
	put(t, s, recordFrom(primarySource, "MAL-2026-4", "9"), rawWithHash("broken", "x"))
	put(t, s, recordFrom(primarySource, "MAL-2026-5", "9"), rawWithHash("replaced", d.Hex))
	put(t, s, recordFrom(primarySource, "MAL-2026-5", "9"), `{}`)

	check := func(when string, s *Store) {
		t.Helper()
		if got := found(t, s, a, b, c, d); !slices.Equal(got, []string{"MAL-2026-1 one", "MAL-2026-2 two"}) {
			t.Errorf("%s: found %v", when, got)
		}
		// The same digits as the hash of another algorithm are another hash.
		if got := found(t, s, archivehash.Digest{Algorithm: "sha512", Hex: a.Hex}); got != nil {
			t.Errorf("%s: other algorithm: %v", when, got)
		}
		if n, unread, err := s.PackageHashCounts(ctx); err != nil || n != 2 || unread != 1 {
			t.Errorf("%s: %d records, %d unread, %v", when, n, unread, err)
		}
	}
	check("stored", s)

	// More digests than fit in one query, the recorded one last.
	var many []archivehash.Digest
	for i := range 2*hashBatch + 1 {
		many = append(many, archivehash.Digest{Algorithm: "sha256", Hex: fmt.Sprintf("%064x", i)})
	}
	if got := found(t, s, append(many, a)...); len(got) != 2 {
		t.Errorf("many digests: %v", got)
	}

	if err := s.MigrateDownTo(ctx, beforePackageHashes); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Reading an old database is refused, never answered with "no match".
	if r, err := Open(ctx, path, Options{ReadOnly: true}); err == nil {
		_ = r.Close()
		t.Error("an old database was opened for reading")
	} else {
		assertUnverified(t, err, ErrSchemaVersion)
	}
	s, err := Open(ctx, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check("migrated", s)
	if err := s.Check(ctx); err != nil {
		t.Error(err)
	}
}

// TestPackageHashesNotIndexed: a database that has the tables, but whose
// records were not put into them, is not read either.
func TestPackageHashesNotIndexed(t *testing.T) {
	ctx := t.Context()
	s, path := openTemp(t)
	put(t, s, recordFrom(primarySource, "MAL-2026-1", "9"), rawWithHash("one", sha256Of("a").Hex))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{
		"DELETE FROM db_metadata WHERE key = 'package_hash_index'",
		"UPDATE db_metadata SET value = '0' WHERE key = 'package_hash_index'",
	} {
		db, err := sql.Open("sqlite", filepath.ToSlash(path))
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.ExecContext(ctx, change)
		_, err2 := db.ExecContext(ctx, "DELETE FROM package_hashes")
		if err := errors.Join(err, err2, db.Close()); err != nil {
			t.Fatal(err)
		}
		if r, err := Open(ctx, path, Options{ReadOnly: true}); err == nil {
			_ = r.Close()
			t.Errorf("%s: opened for reading", change)
		} else {
			assertUnverified(t, err, ErrSchemaVersion)
		}
		w, err := Open(ctx, path, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := found(t, w, sha256Of("a")); len(got) != 1 {
			t.Errorf("%s: after opening it for writing: %v", change, got)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
