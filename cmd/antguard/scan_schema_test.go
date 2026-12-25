// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/remediation"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

const scanSchemaFile = "scan-report.v1.schema.json"

func schemaPath(file string) string { return filepath.Join("..", "..", "api", file) }

func readSchema(t *testing.T, file string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(schemaPath(file))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// closeObjects forbids undocumented fields. The published schema allows
// them, because readers must accept reports of later minor versions.
func closeObjects(v any) {
	switch v := v.(type) {
	case map[string]any:
		if _, ok := v["properties"]; ok && v["type"] == "object" {
			v["additionalProperties"] = false
		}
		for _, x := range v {
			closeObjects(x)
		}
	case []any:
		for _, x := range v {
			closeObjects(x)
		}
	}
}

var compiledSchemas sync.Map // file name -> func() (*jsonschema.Schema, error)

func compileSchema(file string) (*jsonschema.Schema, error) {
	compile, _ := compiledSchemas.LoadOrStore(file, sync.OnceValues(func() (*jsonschema.Schema, error) {
		f, err := os.Open(schemaPath(file))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		doc, err := jsonschema.UnmarshalJSON(f)
		if err != nil {
			return nil, err
		}
		closeObjects(doc)
		c := jsonschema.NewCompiler()
		c.AssertFormat()
		if err := c.AddResource("strict.json", doc); err != nil {
			return nil, err
		}
		return c.Compile("strict.json")
	}))
	return compile.(func() (*jsonschema.Schema, error))()
}

// validateOutput validates JSON output against a published schema with
// unknown fields forbidden.
func validateOutput(t *testing.T, file, out string) {
	t.Helper()
	schema, err := compileSchema(file)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(out))
	if err != nil {
		t.Fatalf("%s: %v:\n%s", file, err, out)
	}
	if err := schema.Validate(doc); err != nil {
		t.Errorf("the output does not match %s: %v", file, err)
	}
}

// checkReport validates a JSON report against the published schema and
// checks that its counts agree with its findings. decodeScan calls it, so
// every scan of the tests is checked.
func checkReport(t *testing.T, out string, rep *scanReport) {
	t.Helper()
	validateOutput(t, scanSchemaFile, out)

	s, n := rep.Summary, len(rep.Findings)
	risk, action, check := s.Unrated, 0, 0
	for _, c := range s.ByRisk {
		risk += c
	}
	for _, c := range s.ByAction {
		action += c
	}
	for _, c := range s.ByCheck {
		if c != nil {
			check += *c
		}
	}
	if s.Findings != n || risk != n || action != n || check != n {
		t.Errorf("%d findings, but summary %+v", n, s)
	}
	if s.Packages != len(rep.Packages) {
		t.Errorf("%d packages, but %d counted", len(rep.Packages), s.Packages)
	}
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		if seen[f.ID] {
			t.Errorf("finding %s is listed twice", f.ID)
		}
		seen[f.ID] = true
	}
}

// schemaProblems compares a schema with the Go type of the output: the same
// fields, required exactly when they are always written, null exactly when
// a pointer is always written, and the same JSON types. notWritten names the
// fields of shared types that this output never has.
func schemaProblems(root map[string]any, typ reflect.Type, notWritten ...string) []string {
	var problems []string
	report := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	defs := root["$defs"].(map[string]any)
	omitted := map[string]bool{}
	used := map[string]bool{}
	var walk func(at string, typ reflect.Type, s map[string]any, nullable bool)

	fields := func(typ reflect.Type) map[string]reflect.StructField {
		out := map[string]reflect.StructField{}
		for _, f := range reflect.VisibleFields(typ) {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if f.IsExported() && !f.Anonymous && name != "-" {
				out[name] = f
			}
		}
		return out
	}
	walk = func(at string, typ reflect.Type, s map[string]any, nullable bool) {
		null := false
		if alt, ok := s["anyOf"].([]any); ok {
			null = true
			s = alt[0].(map[string]any)
		}
		if ref, ok := s["$ref"].(string); ok {
			name := strings.TrimPrefix(ref, "#/$defs/")
			used[name] = true
			s = defs[name].(map[string]any)
		}
		want := s["type"]
		if types, ok := want.([]any); ok {
			null, want = true, types[0]
		}
		if typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		} else {
			nullable = false
		}
		if null != nullable {
			report("%s: null allowed by the schema: %t, written: %t", at, null, nullable)
		}

		text := reflect.TypeFor[encoding.TextMarshaler]()
		got := ""
		switch {
		case typ.Implements(text) || typ.Kind() == reflect.String:
			got = "string"
		case typ.Kind() == reflect.Bool:
			got = "boolean"
		case typ.Kind() == reflect.Int || typ.Kind() == reflect.Int64:
			got = "integer"
		case typ.Kind() == reflect.Float64:
			got = "number"
		case typ.Kind() == reflect.Slice:
			got = "array"
		case typ.Kind() == reflect.Struct || typ.Kind() == reflect.Map:
			got = "object"
		}
		if got != want {
			report("%s: schema type %v, want %q", at, want, got)
			return
		}
		switch {
		case got == "array":
			walk(at+"[]", typ.Elem(), s["items"].(map[string]any), true)
		case got == "object" && typ.Kind() == reflect.Struct:
			props := s["properties"].(map[string]any)
			var required []string
			for _, r := range s["required"].([]any) {
				required = append(required, r.(string))
			}
			fs := fields(typ)
			for name := range props {
				if _, ok := fs[name]; !ok {
					report("%s.%s is in the schema, but never written", at, name)
				}
			}
			for name, f := range fs {
				if slices.Contains(notWritten, at+"."+name) {
					omitted[at+"."+name] = true
					if _, ok := props[name]; ok {
						report("%s.%s is in the schema, but never written", at, name)
					}
					continue
				}
				sub, ok := props[name].(map[string]any)
				if !ok {
					report("%s.%s is not in the schema", at, name)
					continue
				}
				optional := strings.HasSuffix(f.Tag.Get("json"), ",omitempty")
				if slices.Contains(required, name) == optional {
					// The policy is only absent in "antguard explain".
					if typ != reflect.TypeFor[scanFinding]() || name != "policy" {
						report("%s.%s: required and omitempty disagree", at, name)
					}
				}
				walk(at+"."+name, f.Type, sub, !optional)
			}
		}
	}
	walk("report", typ, root, false)
	for name := range defs {
		if !used[name] {
			report("definition %s is not used", name)
		}
	}
	for _, name := range notWritten {
		if !omitted[name] {
			report("%s does not exist", name)
		}
	}
	slices.Sort(problems)
	return problems
}

func texts[T ~string](in []T) []string {
	out := make([]string, len(in))
	for i, x := range in {
		out[i] = string(x)
	}
	return out
}

// TestSchemaEnums: closed value lists of the schema equal the constants.
func TestSchemaEnums(t *testing.T) {
	names := func(n int, name func(int) string) []string {
		var out []string
		for i := range n {
			out = append(out, name(i))
		}
		return out
	}
	levels := names(int(domain.RiskCritical)+1, func(i int) string { return domain.RiskLevel(i).String() })
	checks := []string{checkAdvisory, checkCooldown, checkIntegrity, checkConfusion, checkHardening}
	actions := []string{string(domain.PolicyFail), string(domain.PolicyWarn), string(domain.PolicyIgnore)}
	checkEnums(t, scanSchemaFile, map[string][]string{
		"$defs/risk_level/enum": levels,
		"$defs/rating/enum": names(int(domain.RatingCritical)+1,
			func(i int) string { return domain.Rating(i).String() }),
		"$defs/confidence_level/enum": names(int(domain.ConfidenceHigh)+1,
			func(i int) string { return domain.ConfidenceLevel(i).String() }),
		"$defs/policy_action/enum":            actions,
		"$defs/finding/properties/check/enum": checks,
		"$defs/finding/properties/kind/enum":  {string(domain.FindingVulnerability), string(domain.FindingMalicious), string(domain.FindingRule)},
		"$defs/emergency_exemption/properties/provenance/enum": texts([]cooldown.ProvenanceStatus{
			cooldown.ProvenanceUnknown, cooldown.ProvenanceVerified, cooldown.ProvenanceClaimed, cooldown.ProvenanceUnverified,
		}),
		"$defs/release/properties/status/enum":       {releaseViolation, releaseExempt, releaseExcepted},
		"$defs/database/properties/status/enum":      {dbNotNeeded, dbMissing, dbIncomplete, dbStale, dbFresh},
		"$defs/policy/properties/status/enum":        {policyPass, policyWarn, policyIncomplete, policyFail},
		"$defs/file/properties/status/enum":          {string(domain.FileScanned), string(domain.FileUnsupported), string(domain.FileParseError)},
		"$defs/package/properties/scope/enum":        {string(domain.ScopeProd), string(domain.ScopeDev), string(domain.ScopeOptional), string(domain.ScopePeer)},
		"$defs/package/properties/relationship/enum": {string(domain.RelationshipDirect), string(domain.RelationshipTransitive)},
		"properties/skipped/items/properties/reason/enum": {
			string(scanner.SkipSymlink), string(scanner.SkipIgnoredDir), string(scanner.SkipNotRegular),
			string(scanner.SkipDepthLimit), string(scanner.SkipEntryLimit), string(scanner.SkipUnreadable),
			string(scanner.SkipNotDependencyFile),
		},
		"properties/unresolved/items/properties/kind/enum": {
			string(domain.RequirementRegistry), string(domain.RequirementVCS), string(domain.RequirementURL), string(domain.RequirementPath),
		},
		"properties/acknowledgements/items/properties/status/enum": {ackApplied, ackExpired, ackParseError, ackScanned, ackNotFound, ackExcluded},
		"$defs/exclusion/properties/status/enum": {
			string(scanner.ExclusionApplied), string(scanner.ExclusionExpired), string(scanner.ExclusionNotFound),
			string(scanner.ExclusionWrongType), string(scanner.ExclusionNoEffect),
		},
		"$defs/summary/properties/by_risk/properties":   levels,
		"$defs/summary/properties/by_action/properties": actions,
		"$defs/summary/properties/by_check/properties":  checks,

		"$defs/remediation/properties/status/enum": append(texts(slices.Collect(maps.Keys(remediationStatusKeys))),
			string(remediation.Recommended), string(remediation.AgeUnknown)),
		"$defs/remediation/properties/change/enum": texts([]remediation.Change{
			remediation.ChangeMajor, remediation.ChangeMinor, remediation.ChangePatch,
		}),
		"$defs/remediation/properties/package_manager/enum": texts([]remediation.Manager{
			remediation.NPM, remediation.PNPM, remediation.YarnClassic, remediation.YarnBerry, remediation.Bun, remediation.Pip,
			remediation.Poetry, remediation.UV, remediation.Pipenv, remediation.Go, remediation.Cargo,
		}),
		"$defs/remediation/properties/no_command_reason/enum": texts(slices.Collect(maps.Keys(remediationNoCommandKeys))),
		"$defs/remediation/properties/notes/items/enum":       texts(slices.Collect(maps.Keys(remediationNoteKeys))),
		"$defs/target_checks/properties/exists_reason/enum": texts([]releaseindex.Reason{
			releaseindex.NoIndex, releaseindex.OnlyRecent, releaseindex.OutOfScope, remediation.OtherRegistry,
		}),
		"$defs/rejected_version/properties/reason/enum":   texts(slices.Collect(maps.Keys(remediationRejectKeys))),
		"$defs/target_checks/properties/advisories/enum":  {checkPassed, checkPassedStale},
		"$defs/target_checks/properties/release_age/enum": {checkPassed, checkNotChecked, checkDisabled},

		"$defs/policy/properties/exceptions/items/properties/rule/enum": config.ExceptionRules(),
	})
}

// checkEnums compares the value lists at the given paths of a schema.
func checkEnums(t *testing.T, file string, enums map[string][]string) {
	t.Helper()
	root := readSchema(t, file)
	for path, want := range enums {
		var got []string
		switch v := schemaAt(t, root, path).(type) {
		case []any:
			for _, x := range v {
				got = append(got, x.(string))
			}
		case map[string]any:
			got = slices.Collect(maps.Keys(v))
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %s = %v, want %v", file, path, got, want)
		}
	}
}

// schemaAt returns the part of a schema at a path such as "$defs/risk".
func schemaAt(t *testing.T, root map[string]any, path string) any {
	t.Helper()
	var v any = root
	for _, k := range strings.Split(path, "/") {
		m, ok := v.(map[string]any)
		if ok {
			v, ok = m[k]
		}
		if !ok {
			t.Fatalf("the schema has no %s", path)
		}
	}
	return v
}

// TestScanReportFindings: one list holds the findings of every check, most
// urgent first and the unrated ones last.
func TestScanReportFindings(t *testing.T) {
	setClock(t, textNow)
	dir, db := failingProject(t)
	rep := decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--output", "json"))
	var got []string
	for _, f := range rep.Findings {
		level := "unrated"
		if f.Risk != nil {
			level = f.Risk.Level.String()
		}
		got = append(got, f.Check+" "+level)
	}
	want := []string{"advisory critical", "dependency_confusion high", "lockfile_integrity medium", "release_cooldown unrated"}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v", got, want)
	}
	s := rep.Summary
	if s.Exploited == nil || *s.Exploited != 1 || s.ExploitedRansomware == nil || *s.ExploitedRansomware != 1 ||
		s.FixAvailable == nil || *s.FixAvailable != 1 || s.ByAction["fail"] != 3 || s.ByAction["warn"] != 1 {
		t.Errorf("summary = %+v", s)
	}
	if !rep.Scan.StartedAt.Equal(textNow) || rep.Scan.FinishedAt.Before(rep.Scan.StartedAt) || rep.SchemaVersion != scanSchemaVersion {
		t.Errorf("version %q, times %+v", rep.SchemaVersion, rep.Scan)
	}
	if rep.Tool.Organization != "sumberdev" || rep.Tool.URL != "https://sumberdev.com" || !rep.Attribution.Valid() {
		t.Errorf("tool = %+v, attribution = %+v", rep.Tool, rep.Attribution)
	}
}

// TestScanReportNotCheckedIsNull: what was not checked has no count.
func TestScanReportNotCheckedIsNull(t *testing.T) {
	setClock(t, textNow)
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})
	noKEV := newTestDB(t, textNow, testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	otherData := newTestDB(t, textNow, []domain.Ecosystem{domain.EcosystemGo})
	for name, tt := range map[string]struct {
		db               string
		matched, checked bool
	}{
		"no database":              {filepath.Join(t.TempDir(), "none.sqlite"), false, false},
		"no data of the ecosystem": {otherData, false, false},
		"no KEV catalog":           {noKEV, true, false},
	} {
		s := decodeScan(t, scanIn(t, dir, "scan", "--db-path", tt.db, "--output", "json")).Summary
		for _, n := range []*int{s.Malicious, s.Vulnerabilities, s.FixAvailable, s.ByCheck[checkAdvisory]} {
			if (n != nil) != tt.matched {
				t.Errorf("%s: a count of the advisories is %v", name, n)
			}
		}
		if (s.Exploited != nil) != tt.checked || (s.ExploitedRansomware != nil) != tt.checked {
			t.Errorf("%s: a KEV count is not null", name)
		}
		// npm has no release index and no internal names are declared.
		if s.ByCheck[checkCooldown] != nil || s.ByCheck[checkConfusion] != nil || s.ByCheck[checkIntegrity] == nil {
			t.Errorf("%s: by_check = %v", name, s.ByCheck)
		}
	}
}

// TestReportsHideLocalPaths: JSON reports do not say where the project and
// the database are on the disk.
func TestReportsHideLocalPaths(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range npmLock("7.5.1") {
		p := filepath.Join(base, "work", "app", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	work, app := filepath.Join(base, "work"), filepath.Join(base, "work", "app")
	missing := filepath.Join(base, "home", "vulndb.sqlite")
	for _, tt := range []struct{ dir, arg, want string }{
		{work, app, "app"},
		{work, "app", "app"},
		{base, app, "work/app"},
		{app, ".", "."},
		{filepath.Join(base, "home"), app, "app"},
		{filepath.Join(base, "home"), filepath.Join("..", "work", "app"), "app"},
	} {
		if err := os.MkdirAll(tt.dir, 0o750); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range [][]string{
			{"scan", tt.arg, "--db-path", missing}, {"explain", "CVE-2022-25883", tt.arg, "--db-path", missing}, {"why", "semver", tt.arg},
		} {
			r := scanIn(t, tt.dir, append(cmd, "--output", "json")...)
			var rep struct {
				Target  string
				Project *scanProject
			}
			if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
				t.Fatalf("%v: %v; stderr: %s", cmd, err, r.stderr)
			}
			if rep.Target != tt.want || cmd[0] == "scan" && rep.Project.Name != "app" {
				t.Errorf("%v in %s: target %q, want %q; project %+v", cmd, tt.dir, rep.Target, tt.want, rep.Project)
			}
			if strings.Contains(r.stdout, filepath.ToSlash(base)) || strings.Contains(r.stdout, filepath.Base(base)+string(filepath.Separator)) {
				t.Errorf("%v shows a local path:\n%s", cmd, r.stdout)
			}
		}
	}
}

func TestHideCompromisePaths(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "vulndb.sqlite")
	c := &scanCompromise{Error: "open " + db + ": no", Search: scanSearch{Error: "read " + filepath.Join(dir, "x") + ": no"}}
	hideCompromisePaths(c, dir, db)
	if c.Error != "open vulndb.sqlite: no" || strings.Contains(c.Search.Error, dir) {
		t.Errorf("errors = %q, %q", c.Error, c.Search.Error)
	}
	hideCompromisePaths(nil, dir, db)
}

// TestScanReportInventory: every package is listed once with its files.
func TestScanReportInventory(t *testing.T) {
	setClock(t, time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	files := npmLock("7.5.1")
	files["b/package.json"], files["b/package-lock.json"] = files["package.json"], files["package-lock.json"]
	rep := decodeScan(t, scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--output", "json"))
	if len(rep.Packages) != 1 || rep.Packages[0].PURL != "pkg:npm/semver@7.5.1" || rep.Packages[0].Unresolved ||
		len(rep.Packages[0].Locations) != 2 || rep.Packages[0].Relationship != "direct" {
		t.Errorf("packages = %+v", rep.Packages)
	}
}

// TestReportsHideCredentials: tokens in the dependency declarations of a
// project do not reach any output.
func TestReportsHideCredentials(t *testing.T) {
	const manifest = `{"name":"a","dependencies":{
		"x":"git+https://bob:S3CRET@github.com/a/x.git#main",
		"y":"https://S3CRET@example.com/y-1.0.0.tgz?token=S3CRET"}}`
	for name, files := range map[string]map[string]string{
		"package.json": {"package.json": manifest},
		"package-lock.json v1": {"package.json": manifest, "package-lock.json": `{"name":"a","lockfileVersion":1,"dependencies":{
			"x":{"version":"git+https://bob:S3CRET@github.com/a/x.git#0123456789012345678901234567890123456789","from":"x@git+https://bob:S3CRET@github.com/a/x.git#main"},
			"y":{"version":"https://S3CRET@example.com/y-1.0.0.tgz?token=S3CRET"}}}`},
		"requirements.txt": {"requirements.txt": "--extra-index-url https://bob:S3CRET@pypi.example.com/simple\n" +
			"x @ git+https://bob:S3CRET@github.com/a/x.git@main\ny @ https://bob:S3CRET@example.com/y-1.0.0.tar.gz?token=S3CRET\n"},
	} {
		dir := temprepo.New(t, files, temprepo.Options{})
		for _, output := range []string{"json", "text"} {
			r := scanIn(t, dir, "scan", "--verbose", "--output", output)
			if r.code == domain.ExitUsage || r.stdout == "" {
				t.Errorf("%s: exit %d; stderr: %s", name, r.code, r.stderr)
			}
			if output == "json" {
				if rep := decodeScan(t, r); rep.Summary.ParseErrors != 0 || len(rep.Packages)+len(rep.Unresolved) == 0 {
					t.Errorf("%s: nothing was read: %+v", name, rep.Summary)
				}
			}
			if strings.Contains(r.stdout+r.stderr, "S3CRET") {
				t.Errorf("%s: %s output shows a credential:\n%s", name, output, r.stdout)
			}
		}
	}
}
