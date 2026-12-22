// SPDX-License-Identifier: AGPL-3.0-or-later

package fixture

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
)

// validDoc returns a minimal valid expected.json as a generic map so tests
// can mutate single fields. All package names are synthetic.
func validDoc() map[string]any {
	return map[string]any{
		"schema_version": 1,
		"description":    "synthetic",
		"ecosystem":      "npm",
		"inputs":         []any{"package-lock.json"},
		"exit_code":      0,
		"packages": []any{
			map[string]any{"name": "synthetic-a", "version": "1.0.0", "source": "package-lock.json"},
		},
		"findings": []any{},
		"coverage": map[string]any{"status": "complete", "parsed": []any{"package-lock.json"}},
	}
}

func encode(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseValid(t *testing.T) {
	e, err := Parse(encode(t, validDoc()))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if e.Ecosystem != "npm" || len(e.Packages) != 1 || e.Packages[0].Name != "synthetic-a" {
		t.Errorf("unexpected decode result: %+v", e)
	}
}

func TestParseFailClosedCase(t *testing.T) {
	doc := validDoc()
	doc["inputs"] = []any{"package-lock.json", "broken.lock", "Weird.file"}
	doc["exit_code"] = 3
	doc["exit_reasons"] = []any{"PARSE_ERROR", "COVERAGE_UNSUPPORTED"}
	doc["coverage"] = map[string]any{
		"status":      "partial",
		"parsed":      []any{"package-lock.json"},
		"failed":      []any{"broken.lock"},
		"unsupported": []any{"Weird.file"},
	}
	if _, err := Parse(encode(t, doc)); err != nil {
		t.Fatalf("Parse: %v", err)
	}
}

func TestParseAcknowledgedUnsupported(t *testing.T) {
	doc := validDoc()
	doc["inputs"] = []any{"package-lock.json", "Weird.file"}
	doc["coverage"] = map[string]any{
		"status":                   "partial",
		"parsed":                   []any{"package-lock.json"},
		"unsupported":              []any{"Weird.file"},
		"acknowledged_unsupported": []any{"Weird.file"},
	}
	if _, err := Parse(encode(t, doc)); err != nil {
		t.Fatalf("acknowledged unsupported input with exit 0 rejected: %v", err)
	}
}

func TestParseWithFinding(t *testing.T) {
	doc := validDoc()
	doc["exit_code"] = 1
	doc["exit_reasons"] = []any{"POLICY_FAIL"}
	doc["findings"] = []any{map[string]any{
		"advisory_id":    "TEST-0001",
		"package":        "synthetic-a",
		"version":        "1.0.0",
		"status":         "affected",
		"fixed_versions": []any{"1.0.1"},
		"evidence":       []any{map[string]any{"path": "package-lock.json"}},
	}}
	if _, err := Parse(encode(t, doc)); err != nil {
		t.Fatalf("Parse: %v", err)
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"schema version", func(d map[string]any) { d["schema_version"] = 2 }, "schema_version"},
		{"empty description", func(d map[string]any) { d["description"] = " " }, "description"},
		{"bad ecosystem", func(d map[string]any) { d["ecosystem"] = "NPM" }, "ecosystem"},
		{"missing inputs", func(d map[string]any) { delete(d, "inputs") }, "inputs is required"},
		{"missing packages", func(d map[string]any) { delete(d, "packages") }, "packages is required"},
		{"missing findings", func(d map[string]any) { delete(d, "findings") }, "findings is required"},
		{"exit code range", func(d map[string]any) { d["exit_code"] = 4 }, "exit_code"},
		{"non-zero exit without reason", func(d map[string]any) { d["exit_code"] = 1 }, "exit_reasons must explain"},
		{"reason with exit 0", func(d map[string]any) { d["exit_reasons"] = []any{"POLICY_FAIL"} }, "must be empty"},
		{"bad reason", func(d map[string]any) { d["exit_code"] = 1; d["exit_reasons"] = []any{"policy fail"} }, "exit_reasons[0]"},
		{"unknown field", func(d map[string]any) { d["surprise"] = true }, "unknown field"},
		{"absolute input", func(d map[string]any) { d["inputs"] = []any{"/etc/passwd"} }, "relative"},
		{"windows input", func(d map[string]any) { d["inputs"] = []any{`C:/x`} }, "relative"},
		{"backslash input", func(d map[string]any) { d["inputs"] = []any{`a\b`} }, "forward slashes"},
		{"escaping input", func(d map[string]any) { d["inputs"] = []any{"../x"} }, "inside the case"},
		{"dot input", func(d map[string]any) { d["inputs"] = []any{"."} }, "inside the case"},
		{"duplicate input", func(d map[string]any) { d["inputs"] = []any{"package-lock.json", "package-lock.json"} }, "twice"},
		{"duplicate package", func(d map[string]any) {
			p := map[string]any{"name": "synthetic-a", "version": "1.0.0"}
			d["packages"] = []any{p, p}
		}, "listed twice"},
		{"package without version", func(d map[string]any) {
			d["packages"] = []any{map[string]any{"name": "synthetic-a", "version": ""}}
		}, "version is required"},
		{"source not an input", func(d map[string]any) {
			d["packages"] = []any{map[string]any{"name": "synthetic-a", "version": "1.0.0", "source": "other.json"}}
		}, "not listed in inputs"},
		{"finding for unknown package", func(d map[string]any) {
			d["findings"] = []any{map[string]any{"advisory_id": "TEST-1", "package": "nope", "version": "1", "status": "affected"}}
		}, "not in packages"},
		{"finding bad status", func(d map[string]any) {
			d["findings"] = []any{map[string]any{"advisory_id": "TEST-1", "package": "synthetic-a", "version": "1.0.0", "status": "vulnerable"}}
		}, "status"},
		{"finding bad id", func(d map[string]any) {
			d["findings"] = []any{map[string]any{"advisory_id": "nodash", "package": "synthetic-a", "version": "1.0.0", "status": "affected"}}
		}, "advisory_id"},
		{"coverage status", func(d map[string]any) { d["coverage"] = map[string]any{"status": "done"} }, "coverage.status"},
		{"complete with failures", func(d map[string]any) {
			d["coverage"] = map[string]any{"status": "complete", "failed": []any{"package-lock.json"}}
		}, "complete but"},
		{"partial without detail", func(d map[string]any) { d["coverage"] = map[string]any{"status": "partial"} }, "no failed or unsupported"},
		{"parse failure must exit 3", func(d map[string]any) {
			d["coverage"] = map[string]any{"status": "partial", "failed": []any{"package-lock.json"}}
		}, "exit_code must be 3"},
		{"unacknowledged unsupported must exit 3", func(d map[string]any) {
			d["coverage"] = map[string]any{"status": "unsupported", "unsupported": []any{"package-lock.json"}}
		}, "exit_code must be 3"},
		{"acknowledged not unsupported", func(d map[string]any) {
			d["coverage"] = map[string]any{"status": "complete", "acknowledged_unsupported": []any{"package-lock.json"}}
		}, "not listed in coverage.unsupported"},
		{"bad reference", func(d map[string]any) { d["references"] = []any{"not a url"} }, "absolute URL"},
		{"duplicate tag", func(d map[string]any) { d["tags"] = []any{"x", "x"} }, "tags[1]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := validDoc()
			tt.mutate(doc)
			_, err := Parse(encode(t, doc))
			if err == nil {
				t.Fatalf("Parse succeeded, want error containing %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestParseTrailingDataAndSize(t *testing.T) {
	data := append(encode(t, validDoc()), []byte(" {}")...)
	if _, err := Parse(data); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Errorf("trailing data: err = %v", err)
	}
	if _, err := Parse(make([]byte, MaxExpectedSize+1)); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("oversized input: err = %v", err)
	}
}

func TestValidationErrorListsAllProblems(t *testing.T) {
	doc := validDoc()
	doc["schema_version"] = 9
	doc["ecosystem"] = ""
	_, err := Parse(encode(t, doc))
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v, want *ValidationError", err)
	}
	if len(ve.Problems) != 2 {
		t.Errorf("problems = %q, want 2", ve.Problems)
	}
}

// TestSchemaMatchesGoTypes keeps the published JSON Schema and the Go types
// in sync: every object's properties and required lists must match the
// struct's JSON tags.
func TestSchemaMatchesGoTypes(t *testing.T) {
	path := filepath.Join(testutil.FixturesDir(t), SchemaDir, "expected.schema.json")
	var schema map[string]any
	if err := json.Unmarshal(testutil.MustReadFile(t, path), &schema); err != nil {
		t.Fatalf("schema is not valid JSON: %v", err)
	}
	if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("$schema = %v", schema["$schema"])
	}
	defs, _ := schema["$defs"].(map[string]any)
	finding, _ := defs["finding"].(map[string]any)
	findingProps, _ := finding["properties"].(map[string]any)
	evidence, _ := findingProps["evidence"].(map[string]any)

	objects := []struct {
		name string
		obj  any
		typ  reflect.Type
	}{
		{"root", schema, reflect.TypeFor[Expected]()},
		{"package", defs["package"], reflect.TypeFor[Package]()},
		{"finding", finding, reflect.TypeFor[Finding]()},
		{"evidence", evidence["items"], reflect.TypeFor[Evidence]()},
		{"coverage", defs["coverage"], reflect.TypeFor[Coverage]()},
	}
	for _, o := range objects {
		obj, ok := o.obj.(map[string]any)
		if !ok {
			t.Errorf("%s: schema object not found", o.name)
			continue
		}
		if obj["additionalProperties"] != false {
			t.Errorf("%s: additionalProperties must be false", o.name)
		}
		props, _ := obj["properties"].(map[string]any)
		var schemaProps, schemaRequired []string
		for k := range props {
			schemaProps = append(schemaProps, k)
		}
		req, _ := obj["required"].([]any)
		for _, r := range req {
			schemaRequired = append(schemaRequired, r.(string))
		}
		goProps, goRequired := jsonFields(o.typ)
		sort.Strings(schemaProps)
		sort.Strings(schemaRequired)
		if !reflect.DeepEqual(schemaProps, goProps) {
			t.Errorf("%s: schema properties %v, Go fields %v", o.name, schemaProps, goProps)
		}
		if !reflect.DeepEqual(schemaRequired, goRequired) {
			t.Errorf("%s: schema required %v, Go non-omitempty fields %v", o.name, schemaRequired, goRequired)
		}
	}
}

// jsonFields returns the sorted JSON names of typ's fields and the subset
// without omitempty, which the schema must list as required.
func jsonFields(typ reflect.Type) (all, required []string) {
	for f := range typ.Fields() {
		tag := f.Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		all = append(all, name)
		if !strings.Contains(opts, "omitempty") {
			required = append(required, name)
		}
	}
	sort.Strings(all)
	sort.Strings(required)
	return all, required
}

func FuzzParseExpected(f *testing.F) {
	n := fuzzseed.AddMatching(f, testutil.FixturesDir(f), ExpectedFile)
	if n == 0 {
		f.Fatalf("no expected.json seeds found in the fixture corpus")
	}
	fuzzseed.AddBytes(f, "", "{}", "null", "[]", `{"schema_version":1}`, `{"inputs":["../x"]}`)
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := Parse(data)
		if err != nil {
			if e != nil {
				t.Fatalf("Parse returned a value together with error %v", err)
			}
			return
		}
		// Anything accepted must re-validate after a JSON round trip.
		out, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("marshal accepted document: %v", err)
		}
		if _, err := Parse(out); err != nil {
			t.Fatalf("accepted document fails after round trip: %v\n%s", err, out)
		}
	})
}
