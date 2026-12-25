// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

const (
	explainSchemaFile  = "explain-report.v1.schema.json"
	whySchemaFile      = "why-report.v1.schema.json"
	versionSchemaFile  = "version.v1.schema.json"
	dbStatusSchemaFile = "db-status.v1.schema.json"
)

// outputSchema describes a published schema other than that of the scan
// report.
type outputSchema struct {
	file string
	// command are the words of the command line that produce the output.
	command []string
	typ     reflect.Type
	// notWritten are fields of shared Go types that the output never has.
	notWritten []string
}

var outputSchemas = []outputSchema{
	{explainSchemaFile, []string{"explain"}, reflect.TypeFor[explainReport](), []string{
		// Only findings of the other checks have these, and explain does
		// not evaluate the policy.
		"report.findings[].rule_id", "report.findings[].release", "report.findings[].policy",
	}},
	{whySchemaFile, []string{"why"}, reflect.TypeFor[whyReport](), nil},
	{versionSchemaFile, []string{"version"}, reflect.TypeFor[versionJSON](), nil},
	{dbStatusSchemaFile, []string{"db", "status"}, reflect.TypeFor[statusJSON](), nil},
}

// checkOutputSchema validates the JSON output of the commands with a
// schema. execIn calls it, so every run of the tests is checked. The scan
// report is checked by decodeScan.
func checkOutputSchema(t *testing.T, args []string, out string) {
	t.Helper()
	if !strings.HasPrefix(out, "{") {
		return // Text, or no output because the command failed.
	}
	for _, s := range outputSchemas {
		if !slices.ContainsFunc(s.command, func(word string) bool { return !slices.Contains(args, word) }) {
			validateOutput(t, s.file, out)
			return
		}
	}
}

// TestSchemasDescribeOutput compares every published schema with the Go
// type that the command writes.
func TestSchemasDescribeOutput(t *testing.T) {
	for _, s := range append([]outputSchema{{file: scanSchemaFile, typ: reflect.TypeFor[scanReport]()}}, outputSchemas...) {
		for _, p := range schemaProblems(readSchema(t, s.file), s.typ, s.notWritten...) {
			t.Errorf("%s: %s", s.file, p)
		}
	}
}

// TestSchemaProblems: a field that only the Go type has is found, at the
// top and in a nested object.
func TestSchemaProblems(t *testing.T) {
	type nested struct {
		scanTool
		Added string `json:"added"`
	}
	type report struct {
		whyReport
		Tool  nested `json:"tool"`
		Added *int   `json:"added,omitempty"`
	}
	got := schemaProblems(readSchema(t, whySchemaFile), reflect.TypeFor[report]())
	want := []string{"report.added is not in the schema", "report.tool.added is not in the schema"}
	if !slices.Equal(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}
}

// TestSchemasShareDefinitions: each schema is complete without the others,
// so what they share is a copy, and the copies must be equal.
func TestSchemasShareDefinitions(t *testing.T) {
	scan := readSchema(t, scanSchemaFile)
	shared := map[string]any{
		"tool":        schemaAt(t, scan, "properties/tool"),
		"attribution": schemaAt(t, scan, "properties/attribution"),
		"skipped":     schemaAt(t, scan, "properties/skipped/items"),
		"unresolved":  schemaAt(t, scan, "properties/unresolved/items"),
	}
	for name, def := range scan["$defs"].(map[string]any) {
		shared[name] = def
	}
	equal := func(file, name string, got, want any) {
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %s differs from %s: make them equal", file, name, scanSchemaFile)
		}
	}
	for _, s := range outputSchemas {
		defs := readSchema(t, s.file)["$defs"].(map[string]any)
		for name, def := range defs {
			if want, ok := shared[name]; ok {
				equal(s.file, name, def, want)
			}
		}
		for _, part := range []struct {
			name, of string
			own      []string
		}{
			{"explained_finding", "finding", []string{"kind", "check", "package"}},
			{"kev_entry", "kev", nil},
			{"present_package", "package", nil},
		} {
			def, ok := defs[part.name].(map[string]any)
			if !ok {
				continue
			}
			want := schemaAt(t, scan, "$defs/"+part.of+"/properties").(map[string]any)
			for name, got := range def["properties"].(map[string]any) {
				if w, ok := want[name]; ok && !slices.Contains(part.own, name) {
					equal(s.file, part.name+"."+name, got, w)
				}
			}
		}
	}
	why, explain := readSchema(t, whySchemaFile), readSchema(t, explainSchemaFile)
	equal(whySchemaFile, "coverage", schemaAt(t, why, "$defs/coverage"), schemaAt(t, explain, "$defs/coverage"))
}

// TestSchemaIDs: a schema says where it is published and under which
// license.
func TestSchemaIDs(t *testing.T) {
	for _, file := range []string{scanSchemaFile, explainSchemaFile, whySchemaFile, versionSchemaFile, dbStatusSchemaFile} {
		root := readSchema(t, file)
		if root["$id"] != "https://raw.githubusercontent.com/ihfans/AntTechGuardian/main/api/"+file ||
			root["$comment"] != "SPDX-License-Identifier: Apache-2.0" {
			t.Errorf("%s: $id %v, $comment %v", file, root["$id"], root["$comment"])
		}
	}
}

// TestOutputSchemaEnums: closed value lists equal the constants.
func TestOutputSchemaEnums(t *testing.T) {
	checkEnums(t, explainSchemaFile, map[string][]string{
		"properties/query/properties/kind/enum": {queryAdvisory, queryFinding},
		"properties/status/enum": {
			explainAffected, explainUndetermined, explainNotChecked, explainNoDatabase,
			explainUnknown, explainWithdrawn, explainNotAffected, explainAbsent,
		},
		"properties/not_available/items/examples": slices.Clone(unavailableData),
	})
	checkEnums(t, whySchemaFile, map[string][]string{
		"properties/status/enum": {whyFound, whyOtherVersions, whyDeclaredOnly, whyNotFound},
	})
	checkEnums(t, dbStatusSchemaFile, map[string][]string{
		"properties/freshness/properties/state/enum":           {"fresh", "stale", "missing"},
		"properties/freshness/properties/mode/enum":            {config.DBModeOnline, config.DBModeAirgapped},
		"properties/release_index/items/properties/scope/enum": {"all", string(storage.ScopeTagged)},
	})
}

// TestOutputSchemaRareForms runs what the tests of the commands do not
// cover. execIn validates each output.
func TestOutputSchemaRareForms(t *testing.T) {
	files := npmLock("7.5.1")
	files["Gemfile.lock"], files["old/Gemfile.lock"], files["bad/Gemfile.lock"] = "GEM\n", "GEM\n", "GEM\n"
	files["deep/node_modules/x/package.json"] = "{}"
	files["requirements.txt"] = "-e git+https://github.com/a/b.git@main#egg=b\nrequests>=2.0; python_version < \"3.9\"\n"
	expires := time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.DateOnly)
	files[".antguard.yaml"] = ackConfig("Gemfile.lock", expires) +
		strings.TrimPrefix(excludeConfig("old/", expires, "missing/", expires), "scope:\n") + "db:\n  max_age: 3d\n"
	dir := temprepo.New(t, files, temprepo.Options{})
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	addTestKEV(t, db, testKEVEntry("CVE-2022-25883", domain.RansomwareKnown))
	_, explained := explainIn(t, dir, db, "CVE-2022-25883")
	if explained.Status != explainAffected || len(explained.KEV) != 1 || explained.Findings[0].Risk.KEV == nil ||
		len(explained.Coverage.Exclusions) != 2 || explained.Coverage.Gaps[0].Acknowledgement == nil || explained.Database.MaxAgeOverride != "3d" {
		t.Errorf("explain = %+v", explained)
	}
	for _, query := range []string{"b", "requests"} {
		if _, rep := whyIn(t, dir, query); len(rep.Declared) != 1 {
			t.Errorf("why %s: declared = %+v", query, rep.Declared)
		}
	}

	// A database without a source is reported; without a readable database
	// there is no report.
	none := newTestDB(t, time.Now(), nil)
	r := exec(t, nil, "db", "status", "--db-path", none, "-o", "json")
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stdout, `"state": "missing"`) {
		t.Errorf("no source: exit %d\n%s", r.code, r.stdout)
	}
	damaged := filepath.Join(t.TempDir(), storage.FileName)
	if err := os.WriteFile(damaged, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{damaged, damaged + ".none"} {
		if r := exec(t, nil, "db", "status", "--db-path", path, "-o", "json"); r.code != domain.ExitIncomplete || r.stdout != "" || r.stderr == "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", path, r.code, r.stdout, r.stderr)
		}
	}

	info := buildinfo.Info{Version: "1.0.0", Commit: "0123abc", Date: "2026-12-25T00:00:00Z", GoVersion: "go1.26.0", Platform: "linux/amd64", Modified: true}
	out, err := json.Marshal(versionJSON{Info: info, Attribution: attribution.Meta()})
	if err != nil {
		t.Fatal(err)
	}
	validateOutput(t, versionSchemaFile, string(out))
}
