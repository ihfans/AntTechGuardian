// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cihardening"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev/kevtest"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv/osvtest"
	"github.com/ihfans/AntTechGuardian/internal/policy"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/regression"
)

// importRegressionData builds a database from the records of the corpus
// with the commands a user runs, against local servers.
func importRegressionData(t *testing.T, c *regression.Corpus) string {
	t.Helper()
	entries := map[string][]osvtest.Entry{}
	for id, r := range c.Records {
		dir := strings.Split(r.File, "/")[1]
		for _, eco := range regression.Ecosystems {
			if eco != "" && strings.ReplaceAll(strings.ToLower(eco), " ", "-") == dir && !slices.ContainsFunc(entries[eco], func(e osvtest.Entry) bool { return e.Name == id+".json" }) {
				entries[eco] = append(entries[eco], osvtest.Entry{Name: id + ".json", Data: testutil.MustReadFile(t, c.RecordPath(id))})
			}
		}
	}
	archives := map[string][]byte{}
	db := filepath.Join(t.TempDir(), storage.FileName)
	args := []string{"db", "update", "--source", "osv-direct", "--db-path", db}
	for eco, list := range entries {
		archives[eco] = osvtest.Zip(t, list...)
		args = append(args, "--ecosystem", eco)
	}
	b := osvtest.NewBucket(t, archives)
	f := kevtest.NewFeed(t, testutil.MustReadFile(t, filepath.Join(c.Dir, "data", "kev.json")))
	oldOSV, oldKEV := osvBaseURL, kevURL
	osvBaseURL, kevURL = b.URL, f.URL
	defer func() { osvBaseURL, kevURL = oldOSV, oldKEV }()
	for _, a := range [][]string{args, {"db", "update", "--source", "cisa-kev", "--db-path", db}} {
		if r := exec(t, nil, a...); r.code != domain.ExitOK || strings.Contains(r.stdout, "skipped: 1") {
			t.Fatalf("%v: exit %d: %s\n%s", a, r.code, r.stderr, r.stdout)
		}
	}
	return db
}

// regressionDB returns a copy of the database as it would be if it had been
// updated at now, with the release index of that day.
func regressionDB(t *testing.T, c *regression.Corpus, base string, now time.Time) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), storage.FileName)
	if err := os.WriteFile(path, testutil.MustReadFile(t, base), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := storage.Open(t.Context(), path, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := st.Metadata(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	err = st.Update(t.Context(), func(tx *storage.Tx) error {
		for _, s := range meta.Sources {
			s.FetchedAt = now
			if err := tx.SetSourceFreshness(t.Context(), s); err != nil {
				return err
			}
		}
		return nil
	})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, eco := range []domain.Ecosystem{domain.EcosystemPyPI, domain.EcosystemGo, domain.EcosystemCratesIO} {
		var list []storage.Release
		for _, r := range c.Release {
			if r.Ecosystem == string(eco) && !r.Published.After(now) {
				list = append(list, storage.Release{Name: r.Name, Version: r.Version, Published: r.Published})
			}
		}
		addTestReleases(t, path, eco, now, now, list...)
	}
	return path
}

// TestRegressionCorpus scans every case of testdata/regression and compares
// the report with the expectations, which come from the publishers of the
// data. Do not change an expectation to make this test pass: a difference
// that is not fixed yet belongs in known_divergences with its reason.
func TestRegressionCorpus(t *testing.T) {
	c, err := regression.Load(filepath.Join(testutil.RepoRoot(t), "testdata", "regression"))
	if err != nil {
		t.Fatal(err)
	}
	base := importRegressionData(t, c)
	dbs := map[time.Time]string{}
	for _, cs := range c.Cases {
		now := c.Time(cs)
		if dbs[now] == "" {
			dbs[now] = regressionDB(t, c, base, now)
		}
	}
	var vulns, rules regression.Counts
	summary := regression.NewSummary(c)
	for _, cs := range c.Cases {
		t.Run(cs.ID, func(t *testing.T) {
			setClock(t, c.Time(cs))
			r := scanIn(t, cs.Project(), "scan", "--db-path", dbs[c.Time(cs)], "--output", "json")
			decodeScan(t, r) // validates the report against its schema
			out, err := c.Compare(cs, []byte(r.stdout))
			if err != nil {
				t.Fatal(err)
			}
			if int(r.code) != cs.ExitCode && len(out.Differences) == 0 {
				t.Errorf("exit code %d differs from the report", r.code)
			}
			open, stale := c.Unexplained(cs, out.Differences)
			for _, d := range open {
				t.Error(d)
			}
			for _, d := range stale {
				t.Errorf("known divergence did not occur, remove it from corpus.json: %s", d.Difference)
			}
			summary.Add(c, cs, out)
			vulns.Add(out.Vulnerabilities)
			for _, n := range out.Rules {
				rules.Add(n)
			}
		})
	}
	t.Logf("vulnerabilities %+v", vulns)
	t.Logf("rules %+v", rules)
	// scripts/benchmark reads the counts from this file.
	if name := os.Getenv("ANTGUARD_REGRESSION_REPORT"); name != "" {
		if err := summary.Write(name); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRegressionCorpusIsComplete fails when an ecosystem or a rule has no
// case, so that a new rule cannot be added without one.
func TestRegressionCorpusIsComplete(t *testing.T) {
	c, err := regression.Load(filepath.Join(testutil.RepoRoot(t), "testdata", "regression"))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, cs := range c.Cases {
		have[cs.Ecosystem] = true
		for _, name := range cs.Covers {
			have[cs.Kind+" "+name] = true
		}
	}
	for eco := range regression.Ecosystems {
		if !have[eco] {
			t.Errorf("ecosystem %s has no case", eco)
		}
	}
	checks := slices.Concat(lockintegrity.Rules, cihardening.Rules, []string{
		"advisory", lockintegrity.RulePublic, lockintegrity.RuleSearched, cooldown.RuleID,
		policy.RuleMalware, policy.RuleKEV, policy.RuleKEVRansomware, config.PolicyReleaseCooldown,
		policy.RuleSeverityThreshold, policy.RuleSeverityUnknown,
	})
	for _, name := range checks {
		for _, kind := range []string{regression.Positive, regression.Negative} {
			if !have[fmt.Sprint(kind, " ", name)] {
				t.Errorf("%s has no %s case", name, kind)
			}
		}
	}
}
