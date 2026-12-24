// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// TestMain points the user cache directory at an empty temporary
// directory, so no test ever reads or writes the real vulnerability
// database of the machine running the tests.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "antguard-test-home-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, k := range []string{"HOME", "XDG_CACHE_HOME", "LocalAppData", "USERPROFILE"} {
		_ = os.Setenv(k, home)
	}
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}

// testEcosystems are the ecosystems the default test database has data for.
var testEcosystems = []domain.Ecosystem{domain.EcosystemGo, domain.EcosystemNPM, domain.EcosystemPyPI, domain.EcosystemGitHubActions}

// newTestDB creates a database whose sources for ecos were fetched at
// fetchedAt and which holds advs. It returns the database path.
func newTestDB(t *testing.T, fetchedAt time.Time, ecos []domain.Ecosystem, advs ...*domain.Advisory) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db", storage.FileName)
	st, err := storage.Open(context.Background(), path, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	err = st.Update(context.Background(), func(tx *storage.Tx) error {
		for _, e := range ecos {
			if err := tx.SetSourceFreshness(context.Background(), storage.SourceFreshness{
				Source: dbupdate.SourcePrefix + string(e), FetchedAt: fetchedAt, Origin: "test",
			}); err != nil {
				return err
			}
		}
		for _, a := range advs {
			if err := tx.PutAdvisory(context.Background(), a, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// withTestDB appends --db-path with a fresh, empty test database to the
// arguments of a scan, unless the test chose a database itself.
func withTestDB(t *testing.T, args []string) []string {
	t.Helper()
	if !slices.Contains(args, "scan") || slices.ContainsFunc(args, func(s string) bool {
		return s == "--db-path" || len(s) > 10 && s[:10] == "--db-path="
	}) {
		return args
	}
	return append(slices.Clone(args), "--db-path", newTestDB(t, time.Now(), testEcosystems))
}
