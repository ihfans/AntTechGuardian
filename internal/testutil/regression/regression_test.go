// SPDX-License-Identifier: AGPL-3.0-or-later

package regression

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil"
)

func corpusDir(t testing.TB) string {
	t.Helper()
	return filepath.Join(testutil.RepoRoot(t), "testdata", "regression")
}

func load(t testing.TB) *Corpus {
	t.Helper()
	c, err := Load(corpusDir(t))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestLoadRejects changes one thing in a copy of the corpus at a time.
func TestLoadRejects(t *testing.T) {
	const minimist = "cases/npm/minimist-vulnerable/case.json"
	const jquery = "cases/npm/kev-jquery-vulnerable/case.json"
	tests := map[string]struct{ file, old, new, want string }{
		"unknown field":       {minimist, `"kind"`, `"sort": 1, "kind"`, "unknown field"},
		"trailing data":       {"corpus.json", "\n}\n", "\n}\n{}", "data after the document"},
		"kind":                {minimist, `"positive"`, `"maybe"`, "kind"},
		"counterpart":         {minimist, `npm/minimist-patched`, `npm/none`, "counterpart npm/none does not exist"},
		"missing label":       {minimist, `"GHSA-vh95-rmgr-6w4m"`, `"GHSA-xvch-5gv4-984h"`, "no label for GHSA-vh95-rmgr-6w4m"},
		"record of another":   {minimist, `"GHSA-vh95-rmgr-6w4m"`, `"GHSA-c2qf-rxjj-qqgw"`, "no record GHSA-c2qf-rxjj-qqgw for the package"},
		"fixed version":       {minimist, `"fixed_in": "1.2.6"`, `"fixed_in": "1.2.9"`, "no source names 1.2.9"},
		"severity":            {minimist, `"severity": "critical"`, `"severity": "bad"`, "severity"},
		"details of a pass":   {minimist, `"status": "affected"`, `"status": "not_affected"`, "only an affected version"},
		"kev":                 {jquery, `"kev": "listed",`, ``, `the catalog says "listed"`},
		"exit code":           {minimist, `"exit_code": 1`, `"exit_code": 0`, "do not agree"},
		"rule path":           {"cases/npm/lock-host/case.json", `"path": "package-lock.json"`, `"path": "none.json"`, "none.json does not exist"},
		"provenance":          {"data/sources.json", `"license": "CC0-1.0"`, `"license": ""`, "does not describe"},
		"unlisted record":     {"data/sources.json", `"file": "osv/pypi/GHSA-jfmj-5v4g-7637.json"`, `"file": "osv/pypi/PYSEC-2024-60.json"`, "sources.json does not describe"},
		"divergence of what":  {"corpus.json", `"known_divergences": []`, `"known_divergences": [{"case": "pypi/none", "kind": "exit", "subject": "exit", "reason": "x"}]`, "known divergence"},
		"malicious not known": {"cases/npm/malware-chalk-debug/case.json", `"malicious": true,`, ``, "malicious does not agree"},
	}
	src := os.DirFS(corpusDir(t))
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "corpus")
			if err := os.CopyFS(dir, src); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, filepath.FromSlash(tt.file))
			// Git may check the files out with CRLF line endings on Windows.
			data := strings.ReplaceAll(string(testutil.MustReadFile(t, file)), "\r\n", "\n")
			if !strings.Contains(data, tt.old) {
				t.Fatalf("%s lacks %s", tt.file, tt.old)
			}
			if err := os.WriteFile(file, []byte(strings.Replace(data, tt.old, tt.new, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
	t.Run("case without case.json", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "corpus")
		if err := os.CopyFS(dir, src); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(minimist))); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil {
			t.Error("a case without expectations was accepted")
		}
	})
}

// goodReport is a report that agrees with npm/minimist-vulnerable.
const goodReport = `{"schema_version":"1.2",
"packages":[{"name":"minimist","version":"1.2.5","compared":true}],
"findings":[{"advisory_id":"GHSA-xvch-5gv4-984h","aliases":["CVE-2021-44906"],"package":{"name":"minimist","version":"1.2.5"},
"fixed_versions":["1.2.6","0.2.4"],"location":{"path":"package-lock.json"},
"risk":{"level":"critical","cvss_rating":"critical","kev":null,"malicious":false},"policy":{"action":"fail","rules":["severity-threshold"]}}],
"undetermined":[],"not_checked":[],"not_matched":[],
"exit":{"code":1,"reasons":[{"code":"POLICY_FAIL","message":"severity-threshold"}]}}`

func TestCompare(t *testing.T) {
	c := load(t)
	cs := c.Cases[slices.IndexFunc(c.Cases, func(cs *Case) bool { return cs.ID == "npm/minimist-vulnerable" })]
	finding := goodReport[strings.Index(goodReport, `{"advisory_id"`):strings.Index(goodReport, "],\n\"undetermined\"")]
	rule := `{"rule_id":"AG-LOCK-001","location":{"path":"package-lock.json"}}`
	tests := map[string]struct {
		old, new string
		want     string // kinds of the differences
		vulns    Counts
	}{
		"agrees":         {"", "", "", Counts{TruePositive: 1, TrueNegative: 1}},
		"missing":        {finding, "", "missing", Counts{FalseNegative: 1, TrueNegative: 1}},
		"by alias":       {`"GHSA-xvch-5gv4-984h","aliases":["CVE-2021-44906"]`, `"CVE-2021-44906","aliases":["GHSA-xvch-5gv4-984h"]`, "", Counts{TruePositive: 1, TrueNegative: 1}},
		"not affected":   {finding, finding + "," + strings.ReplaceAll(finding, "GHSA-xvch-5gv4-984h", "GHSA-vh95-rmgr-6w4m"), "false_positive", Counts{TruePositive: 1, FalsePositive: 1}},
		"unknown":        {finding, finding + "," + strings.ReplaceAll(finding, "GHSA-xvch-5gv4-984h", "GHSA-0000-0000-0000"), "unexpected", Counts{TruePositive: 1, FalsePositive: 1, TrueNegative: 1}},
		"twice":          {finding, finding + "," + finding, "duplicate", Counts{TruePositive: 1, TrueNegative: 1}},
		"rule":           {finding, finding + "," + rule, "unexpected", Counts{TruePositive: 1, TrueNegative: 1}},
		"undetermined":   {`"undetermined":[]`, `"undetermined":[{"advisory_id":"GHSA-vh95-rmgr-6w4m","package":{"name":"minimist","version":"1.2.5"}}]`, "undetermined", Counts{TruePositive: 1, Undecided: 1}},
		"fixed version":  {`"1.2.6",`, ``, "detail", Counts{TruePositive: 1, TrueNegative: 1}},
		"severity":       {`"cvss_rating":"critical"`, `"cvss_rating":"low"`, "detail", Counts{TruePositive: 1, TrueNegative: 1}},
		"kev":            {`"kev":null`, `"kev":{"known_ransomware_campaign_use":"Known"}`, "detail", Counts{TruePositive: 1, TrueNegative: 1}},
		"malicious":      {`"malicious":false`, `"malicious":true`, "detail", Counts{TruePositive: 1, TrueNegative: 1}},
		"policy":         {`"action":"fail"`, `"action":"warn"`, "detail", Counts{TruePositive: 1, TrueNegative: 1}},
		"extra package":  {`"packages":[`, `"packages":[{"name":"x","version":"1","compared":true},`, "packages", Counts{TruePositive: 1, TrueNegative: 1}},
		"exit":           {`"code":1`, `"code":3`, "exit", Counts{TruePositive: 1, TrueNegative: 1}},
		"reason of exit": {`"message":"severity-threshold"`, `"message":"kev-block"`, "exit", Counts{TruePositive: 1, TrueNegative: 1}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(goodReport, tt.old) {
				t.Fatalf("the report lacks %s", tt.old)
			}
			out, err := c.Compare(cs, []byte(strings.Replace(goodReport, tt.old, tt.new, 1)))
			if err != nil {
				t.Fatal(err)
			}
			var kinds []string
			for _, d := range out.Differences {
				kinds = append(kinds, d.Kind)
			}
			if got := strings.Join(kinds, " "); got != tt.want {
				t.Errorf("differences = %v, want %s", out.Differences, tt.want)
			}
			if out.Vulnerabilities != tt.vulns {
				t.Errorf("counts = %+v, want %+v", out.Vulnerabilities, tt.vulns)
			}
		})
	}
	for _, bad := range []string{"", "{}", `{"schema_version":"2.0"}`, goodReport + "{}"} {
		if _, err := c.Compare(cs, []byte(bad)); err == nil {
			t.Errorf("report %.30q was accepted", bad)
		}
	}
}

func TestUnexplained(t *testing.T) {
	d := Difference{Kind: DiffExit, Subject: "exit", Want: "0: ", Got: "3: X"}
	c := &Corpus{KnownDivergences: []Divergence{{Case: "npm/a", Difference: d, Reason: "x"}}}
	other := Difference{Kind: DiffMissing, Subject: "y"}
	if open, stale := c.Unexplained(&Case{ID: "npm/a"}, []Difference{d, other}); !slices.Equal(open, []Difference{other}) || len(stale) != 0 {
		t.Errorf("open %v, stale %v", open, stale)
	}
	if open, stale := c.Unexplained(&Case{ID: "npm/a"}, nil); len(open) != 0 || len(stale) != 1 {
		t.Errorf("a divergence that is gone: open %v, stale %v", open, stale)
	}
	if open, stale := c.Unexplained(&Case{ID: "npm/b"}, []Difference{d}); len(open) != 1 || len(stale) != 0 {
		t.Errorf("another case: open %v, stale %v", open, stale)
	}
}

// FuzzCompare feeds reports of any shape to the comparison. A report that is
// accepted but has no findings must never look like an agreement.
func FuzzCompare(f *testing.F) {
	c := load(f)
	cs := c.Cases[slices.IndexFunc(c.Cases, func(cs *Case) bool { return cs.ID == "npm/minimist-vulnerable" })]
	f.Add([]byte(goodReport))
	f.Add([]byte(`{"schema_version":"1.2"}`))
	f.Add([]byte(`{"schema_version":"1.0","findings":[{"rule_id":"AG-LOCK-001"},{"advisory_id":"x"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := c.Compare(cs, data)
		if err != nil {
			return
		}
		v := out.Vulnerabilities
		if n := v.TruePositive + v.FalseNegative; len(out.Differences) == 0 && (v.TruePositive != 1 || n != 1) {
			t.Errorf("agreement without the expected finding: %+v", v)
		}
	})
}
