// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"maps"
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
	"github.com/ihfans/AntTechGuardian/internal/intelligence/ghsa/ghsatest"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv/osvtest"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

const (
	explainSchemaFile  = "explain-report.v1.schema.json"
	whySchemaFile      = "why-report.v1.schema.json"
	versionSchemaFile  = "version.v1.schema.json"
	dbStatusSchemaFile = "db-status.v1.schema.json"
	dbUpdateSchemaFile = "db-update.v1.schema.json"
	dbBuildSchemaFile  = "db-build.v1.schema.json"
	dbExportSchemaFile = "db-export.v1.schema.json"
	dbImportSchemaFile = "db-import.v1.schema.json"
)

// outputSchema describes a published schema other than that of the scan
// report.
type outputSchema struct {
	file string
	// command are the words of the command line that produce the output.
	command []string
	typ     reflect.Type
	// forms replaces typ when the output has several forms: the Go type of
	// each definition that the schema accepts.
	forms map[string]reflect.Type
	// notWritten are fields of shared Go types that the output never has.
	notWritten []string
}

var outputSchemas = []outputSchema{
	{file: explainSchemaFile, command: []string{"explain"}, typ: reflect.TypeFor[explainReport](), notWritten: []string{
		// Only findings of the other checks have these, and explain does
		// not evaluate the policy.
		"report.findings[].release", "report.findings[].policy",
	}},
	{file: whySchemaFile, command: []string{"why"}, typ: reflect.TypeFor[whyReport]()},
	{file: versionSchemaFile, command: []string{"version"}, typ: reflect.TypeFor[versionJSON]()},
	{file: dbStatusSchemaFile, command: []string{"db", "status"}, typ: reflect.TypeFor[statusJSON]()},
	{file: dbUpdateSchemaFile, command: []string{"db", "update"}, forms: map[string]reflect.Type{
		"osv_update":           reflect.TypeFor[updateReportJSON](),
		"ghsa_update":          reflect.TypeFor[ghsaUpdateJSON](),
		"kev_update":           reflect.TypeFor[kevUpdateJSON](),
		"release_index_update": reflect.TypeFor[releaseUpdateJSON](),
	}},
	{file: dbBuildSchemaFile, command: []string{"db", "build"}, typ: reflect.TypeFor[buildReportJSON]()},
	{file: dbExportSchemaFile, command: []string{"db", "export"}, typ: reflect.TypeFor[exportReportJSON]()},
	{file: dbImportSchemaFile, command: []string{"db", "import"}, typ: reflect.TypeFor[importReportJSON]()},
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
		problems := schemaProblems
		if s.forms != nil {
			problems = func(root map[string]any, _ reflect.Type, _ ...string) []string { return formProblems(root, s.forms) }
		}
		for _, p := range problems(readSchema(t, s.file), s.typ, s.notWritten...) {
			t.Errorf("%s: %s", s.file, p)
		}
	}
}

// formProblems is schemaProblems for a schema that accepts one of several
// forms. A definition must be used by at least one of them.
func formProblems(root map[string]any, forms map[string]reflect.Type) []string {
	var problems, refs []string
	for _, alt := range root["oneOf"].([]any) {
		refs = append(refs, strings.TrimPrefix(alt.(map[string]any)["$ref"].(string), "#/$defs/"))
	}
	slices.Sort(refs)
	names := slices.Sorted(maps.Keys(forms))
	if !slices.Equal(refs, names) {
		problems = append(problems, fmt.Sprintf("accepts %q, but the forms are %q", refs, names))
	}
	defs := root["$defs"].(map[string]any)
	shared := maps.Clone(defs)
	for name := range forms {
		delete(shared, name)
	}
	unused := map[string]int{}
	for _, name := range names {
		def, ok := defs[name].(map[string]any)
		if !ok {
			continue
		}
		form := maps.Clone(def)
		form["$defs"] = shared
		for _, p := range schemaProblems(form, forms[name]) {
			if strings.HasPrefix(p, "definition ") {
				unused[p]++
				continue
			}
			problems = append(problems, name+": "+p)
		}
	}
	for p, n := range unused {
		if n == len(forms) {
			problems = append(problems, p)
		}
	}
	return problems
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
	status, update := readSchema(t, dbStatusSchemaFile), readSchema(t, dbUpdateSchemaFile)
	for name, path := range map[string]string{
		"kev_catalog":  "properties/kev/properties/catalog",
		"kev_coverage": "properties/kev/properties/coverage",
	} {
		if !reflect.DeepEqual(schemaAt(t, update, "$defs/"+name), schemaAt(t, status, path)) {
			t.Errorf("%s: %s differs from %s: make them equal", dbUpdateSchemaFile, name, dbStatusSchemaFile)
		}
	}
	build, imported, exported := readSchema(t, dbBuildSchemaFile), readSchema(t, dbImportSchemaFile), readSchema(t, dbExportSchemaFile)
	for _, c := range []struct {
		file      string
		got, want map[string]any
		path      string
	}{
		{dbBuildSchemaFile, build, update, "$defs/archive"},
		{dbBuildSchemaFile, build, update, "$defs/kev_catalog"},
		{dbBuildSchemaFile, build, update, "$defs/kev_coverage"},
		{dbImportSchemaFile, imported, status, "properties/freshness"},
		{dbImportSchemaFile, imported, status, "properties/exit"},
		{dbImportSchemaFile, imported, status, "$defs/source"},
		{dbExportSchemaFile, exported, status, "$defs/source"},
		{dbExportSchemaFile, exported, imported, "$defs/bundled_database"},
	} {
		if !reflect.DeepEqual(schemaAt(t, c.got, c.path), schemaAt(t, c.want, c.path)) {
			t.Errorf("%s: %s differs from the other schemas of \"db\": make them equal", c.file, c.path)
		}
	}
	index := schemaAt(t, update, "$defs/release_ecosystem/properties").(map[string]any)
	for name, want := range schemaAt(t, status, "properties/release_index/items/properties").(map[string]any) {
		if !reflect.DeepEqual(index[name], want) {
			t.Errorf("%s: release_ecosystem.%s differs from %s: make them equal", dbUpdateSchemaFile, name, dbStatusSchemaFile)
		}
	}
	equal(whySchemaFile, "coverage", schemaAt(t, why, "$defs/coverage"), schemaAt(t, explain, "$defs/coverage"))
}

// TestSchemaIDs: a schema says where it is published and under which
// license.
func TestSchemaIDs(t *testing.T) {
	for _, file := range []string{scanSchemaFile, explainSchemaFile, whySchemaFile, versionSchemaFile, dbStatusSchemaFile, dbUpdateSchemaFile, dbBuildSchemaFile, dbExportSchemaFile, dbImportSchemaFile} {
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
		"properties/query/properties/kind/enum": {queryAdvisory, queryFinding, queryRule},
		"properties/status/enum": {
			explainAffected, explainUndetermined, explainNotChecked, explainNoDatabase,
			explainUnknown, explainWithdrawn, explainNotAffected, explainAbsent,
			explainRuleFindings, explainRuleClear,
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
	checkEnums(t, dbUpdateSchemaFile, map[string][]string{
		"$defs/ghsa_update/properties/source/enum":       {sourceGHSA, sourceGHSAMalware},
		"$defs/release_warning/properties/code/examples": {warnWindowCutsIndex, warnWindowBelowCooldown},
	})
	update := readSchema(t, dbUpdateSchemaFile)
	for form, source := range map[string]string{
		"osv_update": sourceOSVDirect, "kev_update": sourceCISAKEV, "release_index_update": sourceReleaseIndex,
	} {
		if got := schemaAt(t, update, "$defs/"+form+"/properties/source/const"); got != source {
			t.Errorf("%s: source %v, want %q", form, got, source)
		}
	}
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

// TestDBUpdateSchema runs every source with JSON output. A failed update
// prints nothing on stdout.
func TestDBUpdateSchema(t *testing.T) {
	bucket := fakeOSV(t)
	github := fakeGHSA(t)
	feed := fakeKEV(t)
	goIndex, _ := fakeReleaseFeeds(t)
	bucket.SetArchive("Go", osvtest.Zip(t,
		osvtest.Record("TEST-0001", "Go", "example.invalid/mod", "2026-01-01T00:00:00Z"),
		osvtest.Entry{Name: "TEST-0002.json", Data: []byte("{")}))
	db := filepath.Join(t.TempDir(), storage.FileName)
	update := func(source string, args ...string) result {
		t.Helper()
		return exec(t, nil, append([]string{"db", "update", "--db-path", db, "-o", "json", "--source", source}, args...)...)
	}
	outputs := map[string]string{}
	succeeds := func(source, want string, args ...string) {
		t.Helper()
		r := update(source, args...)
		if r.code != domain.ExitOK || !strings.Contains(r.stdout, want) {
			t.Fatalf("%s: exit %d, want %s in the output:\n%s\n%s", source, r.code, want, r.stdout, r.stderr)
		}
		// execIn found the schema by the arguments; this names it.
		validateOutput(t, dbUpdateSchemaFile, r.stdout)
		outputs[source] = r.stdout
	}
	osvArgs := []string{"--ecosystem", "Go", "--ecosystem", "crates.io"}
	indexArgs := []string{"--ecosystem", "Go", "--ecosystem", "PyPI"}
	succeeds(sourceOSVDirect, `"rejected": 1`, osvArgs...)
	succeeds(sourceOSVDirect, `"not_modified": true`, osvArgs...)
	succeeds(sourceGHSA, `"commit_time"`)
	succeeds(sourceGHSA, `"not_modified": true`)
	github.SetArchive(ghsatest.Archive(t, time.Now(), ghsatest.Reviewed(ghsatest.ID(0), "GitHub Actions", "example/action", "2", "")))
	succeeds(sourceGHSA, `"GHSA-c2qf-rxjj-qqgw"`)
	github.Quota.Store(1)
	succeeds(sourceGHSAMalware, `"complete": false`)
	github.Quota.Store(50)
	succeeds(sourceGHSAMalware, `"complete": true`)
	succeeds(sourceCISAKEV, `"not_modified": false`)
	succeeds(sourceCISAKEV, `"not_modified": true`)
	succeeds(sourceReleaseIndex, `"resumed": false`, indexArgs...)
	succeeds(sourceReleaseIndex, `"resumed": true`, indexArgs...)

	fails := func(code domain.ExitCode, source string, args ...string) {
		t.Helper()
		if r := update(source, args...); r.code != code || r.stdout != "" || r.stderr == "" {
			t.Errorf("%s %q: exit %d, want %d, stdout %q, stderr %q", source, args, r.code, code, r.stdout, r.stderr)
		}
	}
	bucket.Fail.Store(1000)
	github.Quota.Store(0)
	github.SetArchive([]byte("not an archive"))
	feed.Fail.Store(1000)
	goIndex.Fail.Store(500)
	fails(domain.ExitIncomplete, sourceOSVDirect, osvArgs...)
	fails(domain.ExitIncomplete, sourceGHSA)
	fails(domain.ExitIncomplete, sourceGHSAMalware)
	fails(domain.ExitIncomplete, sourceCISAKEV)
	fails(domain.ExitIncomplete, sourceReleaseIndex, indexArgs...)
	fails(domain.ExitUsage, sourceOSVDirect)
	fails(domain.ExitUsage, sourceReleaseIndex, "--ecosystem", "npm")

	// The form follows the source, and unknown fields are forbidden here, as
	// for the other schemas.
	schema, err := compileSchema(dbUpdateSchemaFile)
	if err != nil {
		t.Fatal(err)
	}
	valid := func(source string, change func(map[string]any)) bool {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal([]byte(outputs[source]), &doc); err != nil {
			t.Fatal(err)
		}
		change(doc)
		return schema.Validate(doc) == nil
	}
	nested := map[string]string{sourceOSVDirect: "archives", sourceReleaseIndex: "ecosystems"}
	for source := range outputs {
		if !valid(source, func(map[string]any) {}) {
			t.Errorf("%s: the unchanged output is refused", source)
		}
		for name, change := range map[string]func(map[string]any){
			"unknown field":  func(doc map[string]any) { doc["undocumented"] = 1 },
			"unknown source": func(doc map[string]any) { doc["source"] = "other" },
			"no source":      func(doc map[string]any) { delete(doc, "source") },
			"another source": func(doc map[string]any) {
				doc["source"] = map[bool]string{true: sourceCISAKEV, false: sourceOSVDirect}[source == sourceOSVDirect]
			},
			"unknown nested field": func(doc map[string]any) {
				if list, ok := doc[nested[source]].([]any); ok {
					list[0].(map[string]any)["undocumented"] = 1
				} else {
					doc["attribution"].(map[string]any)["undocumented"] = 1
				}
			},
		} {
			if valid(source, change) {
				t.Errorf("%s: %s is accepted", source, name)
			}
		}
	}
}
