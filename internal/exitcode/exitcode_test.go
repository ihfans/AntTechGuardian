// SPDX-License-Identifier: AGPL-3.0-or-later

package exitcode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func TestStableValues(t *testing.T) {
	// These numbers are a public contract and must never change.
	want := map[Code]int{OK: 0, PolicyFail: 1, Usage: 2, Incomplete: 3}
	for c, n := range want {
		if int(c) != n {
			t.Errorf("code %v = %d, want %d", c, int(c), n)
		}
	}
}

func TestMaxPriority(t *testing.T) {
	tests := []struct {
		in   []Code
		want Code
	}{
		{nil, OK},
		{[]Code{OK}, OK},
		{[]Code{OK, PolicyFail}, PolicyFail},
		{[]Code{PolicyFail, Incomplete}, Incomplete},
		{[]Code{Incomplete, PolicyFail}, Incomplete},
		{[]Code{Incomplete, Usage}, Usage},
		{[]Code{Usage, Incomplete, PolicyFail, OK}, Usage},
		{[]Code{PolicyFail, OK, PolicyFail}, PolicyFail},
		{[]Code{OK, Code(42)}, Code(42)},           // unknown never yields success
		{[]Code{Code(42), Usage}, Usage},           // but still loses to usage
		{[]Code{Incomplete, Code(42)}, Incomplete}, // ties keep the first
	}
	for _, tt := range tests {
		t.Run(fmt.Sprint(tt.in), func(t *testing.T) {
			if got := Max(tt.in...); got != tt.want {
				t.Errorf("Max(%v) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

func TestReasonCodeMapping(t *testing.T) {
	want := map[ReasonCode]Code{
		ReasonPolicyFail:            PolicyFail,
		ReasonCoverageUnsupported:   Incomplete,
		ReasonParseError:            Incomplete,
		ReasonDBStale:               Incomplete,
		ReasonDBUnverified:          Incomplete,
		ReasonPolicyInvalid:         Incomplete,
		ReasonUsage:                 Usage,
		ReasonConfigInvalid:         Usage,
		ReasonInterrupted:           Incomplete,
		ReasonInternal:              Incomplete,
		ReasonCode("SOMETHING_NEW"): Incomplete,
	}
	for r, c := range want {
		if got := r.Code(); got != c {
			t.Errorf("%s.Code() = %d, want %d", r, got, c)
		}
	}
}

func TestResultAggregation(t *testing.T) {
	var r Result
	if r.Code() != OK {
		t.Fatalf("empty result code = %d, want 0", r.Code())
	}
	r.Add(ReasonPolicyFail, "kev-block")
	if r.Code() != PolicyFail {
		t.Fatalf("code = %d, want 1", r.Code())
	}
	r.Add(ReasonParseError, "package-lock.json")
	r.Add(ReasonPolicyFail, "kev-block") // duplicate
	if r.Code() != Incomplete {
		t.Fatalf("code = %d, want 3: policy failure must not hide incomplete coverage", r.Code())
	}
	if n := len(r.Reasons()); n != 2 {
		t.Fatalf("reasons = %d, want 2 (duplicates collapsed)", n)
	}
	r.Add(ReasonUsage, "")
	if r.Code() != Usage {
		t.Fatalf("code = %d, want 2", r.Code())
	}
	// Every reason stays visible even though only one exit code wins.
	got := r.Reasons()
	if got[0].Code != ReasonPolicyFail || got[1].Code != ReasonParseError || got[2].Code != ReasonUsage {
		t.Fatalf("reasons out of order: %+v", got)
	}
}

func TestSummaryJSON(t *testing.T) {
	var empty Result
	b, err := json.Marshal(empty.Summary())
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"code":0,"reasons":[]}` {
		t.Errorf("empty summary = %s", b)
	}

	var r Result
	r.Add(ReasonDBStale, "database is 5 days old")
	r.Add(ReasonPolicyFail, "")
	b, err = json.Marshal(r.Summary())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"code":3,"reasons":[{"code":"DB_STALE","exit_code":3,"message":"database is 5 days old"},{"code":"POLICY_FAIL","exit_code":1}]}`
	if string(b) != want {
		t.Errorf("summary =\n%s\nwant\n%s", b, want)
	}
}

func TestResultConcurrent(t *testing.T) {
	var r Result
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			r.Add(ReasonParseError, fmt.Sprint("file ", i))
			_ = r.Code()
		})
	}
	wg.Wait()
	if n := len(r.Reasons()); n != 50 {
		t.Fatalf("reasons = %d, want 50", n)
	}
}

func TestFromError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want Code
		why  ReasonCode
	}{
		{"nil", nil, OK, ""},
		{"usage", New(ReasonUsage, errors.New("bad flag")), Usage, ReasonUsage},
		{"wrapped usage", fmt.Errorf("ctx: %w", New(ReasonConfigInvalid, errors.New("x"))), Usage, ReasonConfigInvalid},
		{"policy", New(ReasonPolicyFail, nil), PolicyFail, ReasonPolicyFail},
		{"canceled", fmt.Errorf("scan: %w", context.Canceled), Incomplete, ReasonInterrupted},
		{"plain", errors.New("boom"), Incomplete, ReasonInternal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FromError(tt.err); got != tt.want {
				t.Errorf("FromError = %d, want %d", got, tt.want)
			}
			why, _ := ReasonOf(tt.err)
			if why != tt.why {
				t.Errorf("ReasonOf = %q, want %q", why, tt.why)
			}
		})
	}
	if New(ReasonPolicyFail, nil).Error() != "POLICY_FAIL" {
		t.Error("Error() without cause should return the reason code")
	}
}
