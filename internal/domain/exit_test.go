// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"reflect"
	"testing"
	"time"
)

func reasons(codes ...ReasonCode) []ExitReason {
	out := make([]ExitReason, len(codes))
	for i, c := range codes {
		out[i] = ExitReason{Code: c}
	}
	return out
}

func TestResolveExitCode(t *testing.T) {
	tests := []struct {
		name string
		in   []ExitReason
		want ExitCode
	}{
		{"no reasons", nil, ExitOK},
		{"policy only", reasons(ReasonPolicyFail), ExitPolicyFail},
		{"usage only", reasons(ReasonUsageError), ExitUsage},
		{"coverage", reasons(ReasonCoverageUnsupported), ExitIncomplete},
		{"parse", reasons(ReasonParseError), ExitIncomplete},
		{"db stale", reasons(ReasonDBStale), ExitIncomplete},
		{"db unverified", reasons(ReasonDBUnverified), ExitIncomplete},
		{"db missing", reasons(ReasonDBMissing), ExitIncomplete},
		{"policy invalid", reasons(ReasonPolicyInvalid), ExitIncomplete},
		{"scan error", reasons(ReasonScanError), ExitIncomplete},
		{"3 beats 1", reasons(ReasonPolicyFail, ReasonDBStale), ExitIncomplete},
		{"3 beats 1 any order", reasons(ReasonDBStale, ReasonPolicyFail), ExitIncomplete},
		{"2 beats 3 and 1", reasons(ReasonPolicyFail, ReasonCoverageUnsupported, ReasonUsageError), ExitUsage},
		{"unknown code fails closed", reasons("SOMETHING_NEW"), ExitIncomplete},
		{"unknown code beats policy", reasons(ReasonPolicyFail, "SOMETHING_NEW"), ExitIncomplete},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ResolveExitCode(tt.in); got != tt.want {
				t.Errorf("ResolveExitCode = %d, want %d", got, tt.want)
			}
		})
	}
	r := ScanResult{ExitReasons: reasons(ReasonPolicyFail)}
	if r.ExitCode() != ExitPolicyFail {
		t.Error("ScanResult.ExitCode does not use its reasons")
	}
}

func TestSortExitReasons(t *testing.T) {
	in := []ExitReason{
		{Code: ReasonPolicyFail, Subject: "kev-block"},
		{Code: ReasonParseError, Subject: "b.lock"},
		{Code: ReasonUsageError},
		{Code: ReasonParseError, Subject: "a.lock"},
		{Code: ReasonPolicyFail, Subject: "kev-block"},
		{Code: ReasonCoverageUnsupported, Subject: "Gemfile.lock"},
	}
	want := []ExitReason{
		{Code: ReasonUsageError},
		{Code: ReasonCoverageUnsupported, Subject: "Gemfile.lock"},
		{Code: ReasonParseError, Subject: "a.lock"},
		{Code: ReasonParseError, Subject: "b.lock"},
		{Code: ReasonPolicyFail, Subject: "kev-block"},
	}
	if got := SortExitReasons(in); !reflect.DeepEqual(got, want) {
		t.Errorf("SortExitReasons = %v, want %v", got, want)
	}
}

func TestCoverageExitReasons(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	ack := func(exp time.Time) *Acknowledgement {
		return &Acknowledgement{Reason: "not yet supported", Expires: exp}
	}
	tests := []struct {
		name         string
		cov          Coverage
		want         []ExitReason
		wantComplete bool
	}{
		{name: "all scanned", cov: Coverage{Files: []FileCoverage{{Path: "go.sum", Status: FileScanned}}}, wantComplete: true},
		{name: "empty", cov: Coverage{}, wantComplete: true},
		{
			name: "unsupported",
			cov:  Coverage{Files: []FileCoverage{{Path: "Gemfile.lock", Status: FileUnsupported}}},
			want: []ExitReason{{Code: ReasonCoverageUnsupported, Subject: "Gemfile.lock"}},
		},
		{
			name:         "acknowledged unsupported",
			cov:          Coverage{Files: []FileCoverage{{Path: "Gemfile.lock", Status: FileUnsupported, Acknowledgement: ack(now.Add(time.Hour))}}},
			wantComplete: true,
		},
		{
			name: "expired acknowledgement",
			cov:  Coverage{Files: []FileCoverage{{Path: "Gemfile.lock", Status: FileUnsupported, Acknowledgement: ack(now)}}},
			want: []ExitReason{{Code: ReasonCoverageUnsupported, Subject: "Gemfile.lock"}},
		},
		{
			name: "parse error cannot be acknowledged",
			cov:  Coverage{Files: []FileCoverage{{Path: "yarn.lock", Status: FileParseError, Acknowledgement: ack(now.Add(time.Hour))}}},
			want: []ExitReason{{Code: ReasonParseError, Subject: "yarn.lock"}},
		},
		{
			name: "unknown status fails closed",
			cov:  Coverage{Files: []FileCoverage{{Path: "x", Status: "skipped"}}},
			want: []ExitReason{{Code: ReasonScanError, Subject: "x"}},
		},
		{
			name: "allow partial accepts unsupported files but stays incomplete",
			cov:  Coverage{AllowPartial: true, Files: []FileCoverage{{Path: "Gemfile.lock", Status: FileUnsupported}}},
		},
		{
			name: "allow partial never accepts a parse error",
			cov: Coverage{AllowPartial: true, Files: []FileCoverage{
				{Path: "Gemfile.lock", Status: FileUnsupported}, {Path: "yarn.lock", Status: FileParseError},
			}},
			want: []ExitReason{{Code: ReasonParseError, Subject: "yarn.lock"}},
		},
		{
			name: "allow partial never accepts an unknown status",
			cov:  Coverage{AllowPartial: true, Files: []FileCoverage{{Path: "x", Status: "skipped"}}},
			want: []ExitReason{{Code: ReasonScanError, Subject: "x"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cov.ExitReasons(now); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ExitReasons = %v, want %v", got, tt.want)
			}
			if got := tt.cov.Complete(now); got != tt.wantComplete {
				t.Errorf("Complete = %v, want %v", got, tt.wantComplete)
			}
		})
	}
}

func TestCoverageValidate(t *testing.T) {
	exp := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	good := Coverage{Files: []FileCoverage{
		{Path: "go.sum", Status: FileScanned},
		{Path: "legacy/Gemfile.lock", Status: FileUnsupported, Acknowledgement: &Acknowledgement{Reason: "later", Expires: exp}},
	}}
	if err := good.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	bad := []Coverage{
		{Files: []FileCoverage{{Path: "/abs", Status: FileScanned}}},
		{Files: []FileCoverage{{Path: "a", Status: "nope"}}},
		{Files: []FileCoverage{{Path: "a", Status: FileParseError, Acknowledgement: &Acknowledgement{Reason: "r", Expires: exp}}}},
		{Files: []FileCoverage{{Path: "a", Status: FileUnsupported, Acknowledgement: &Acknowledgement{Expires: exp}}}},
		{Files: []FileCoverage{{Path: "a", Status: FileUnsupported, Acknowledgement: &Acknowledgement{Reason: "r"}}}},
	}
	for i, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("case %d: invalid coverage accepted", i)
		}
	}
	if n := good.Count(FileUnsupported); n != 1 {
		t.Errorf("Count = %d", n)
	}
}

func TestPolicyResult(t *testing.T) {
	r := PolicyResult{Decisions: []PolicyDecision{
		{RuleID: "high-review", Action: PolicyWarn},
		{RuleID: "kev-block", Action: PolicyFail, FindingID: "agf1-a"},
		{RuleID: "kev-block", Action: PolicyFail, FindingID: "agf1-b"},
		{RuleID: "block-malware", Action: PolicyFail},
	}}
	if !r.Failed() {
		t.Error("Failed = false")
	}
	want := []ExitReason{{Code: ReasonPolicyFail, Subject: "block-malware"}, {Code: ReasonPolicyFail, Subject: "kev-block"}}
	if got := r.ExitReasons(); !reflect.DeepEqual(got, want) {
		t.Errorf("ExitReasons = %v", got)
	}
	empty := PolicyResult{Decisions: []PolicyDecision{{RuleID: "x", Action: PolicyIgnore}}}
	if empty.Failed() || len(empty.ExitReasons()) != 0 {
		t.Error("ignore decision failed the policy")
	}
}

func TestReasonCodeTable(t *testing.T) {
	// The mapping is a public contract: changing an entry is a breaking
	// change and must be reflected in docs/cli.md and docs/cli.id.md.
	want := map[ReasonCode]ExitCode{
		"POLICY_FAIL":          ExitPolicyFail,
		"USAGE_ERROR":          ExitUsage,
		"CONFIG_INVALID":       ExitUsage,
		"COVERAGE_UNSUPPORTED": ExitIncomplete,
		"PARSE_ERROR":          ExitIncomplete,
		"SCAN_ERROR":           ExitIncomplete,
		"SCOPE_EMPTY":          ExitIncomplete,
		"DB_MISSING":           ExitIncomplete,
		"DB_STALE":             ExitIncomplete,
		"DB_UNVERIFIED":        ExitIncomplete,
		"DB_UPDATE_FAILED":     ExitIncomplete,
		"MATCH_INCOMPLETE":     ExitIncomplete,
		"LOOKUP_NOT_FOUND":     ExitIncomplete,
		"POLICY_INVALID":       ExitIncomplete,
		"INTERRUPTED":          ExitIncomplete,
		"INTERNAL_ERROR":       ExitIncomplete,
	}
	if got := ReasonCodes(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ReasonCodes() = %v, want %v", got, want)
	}
	for r, c := range want {
		if !r.Known() {
			t.Errorf("%s not known", r)
		}
		if got := r.ExitCode(); got != c {
			t.Errorf("%s.ExitCode() = %d, want %d", r, got, c)
		}
	}
	if ReasonCode("SOMETHING_NEW").Known() {
		t.Error("unknown reason reported as known")
	}
	ReasonCodes()[ReasonPolicyFail] = ExitOK
	if ReasonPolicyFail.ExitCode() != ExitPolicyFail {
		t.Error("ReasonCodes returned the internal map")
	}
}

func TestStableExitCodeValues(t *testing.T) {
	want := map[ExitCode]int{ExitOK: 0, ExitPolicyFail: 1, ExitUsage: 2, ExitIncomplete: 3}
	for c, n := range want {
		if int(c) != n {
			t.Errorf("exit code %d, want %d", int(c), n)
		}
	}
}

func TestMaxExitCode(t *testing.T) {
	tests := []struct {
		in   []ExitCode
		want ExitCode
	}{
		{nil, ExitOK},
		{[]ExitCode{ExitOK}, ExitOK},
		{[]ExitCode{ExitOK, ExitPolicyFail}, ExitPolicyFail},
		{[]ExitCode{ExitPolicyFail, ExitIncomplete}, ExitIncomplete},
		{[]ExitCode{ExitIncomplete, ExitPolicyFail}, ExitIncomplete},
		{[]ExitCode{ExitIncomplete, ExitUsage}, ExitUsage},
		{[]ExitCode{ExitUsage, ExitIncomplete, ExitPolicyFail, ExitOK}, ExitUsage},
		{[]ExitCode{ExitOK, ExitCode(42)}, ExitCode(42)},           // unknown never yields success
		{[]ExitCode{ExitCode(42), ExitUsage}, ExitUsage},           // but still loses to usage
		{[]ExitCode{ExitIncomplete, ExitCode(42)}, ExitIncomplete}, // ties keep the first
	}
	for _, tt := range tests {
		if got := MaxExitCode(tt.in...); got != tt.want {
			t.Errorf("MaxExitCode(%v) = %d, want %d", tt.in, got, tt.want)
		}
	}
}
