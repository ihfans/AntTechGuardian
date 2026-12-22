// SPDX-License-Identifier: AGPL-3.0-or-later

package exitcode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestResultAggregation(t *testing.T) {
	var r Result
	if r.Code() != domain.ExitOK {
		t.Fatalf("empty result code = %d, want 0", r.Code())
	}
	r.Add(domain.ReasonPolicyFail, "kev-block")
	if r.Code() != domain.ExitPolicyFail {
		t.Fatalf("code = %d, want 1", r.Code())
	}
	r.Add(domain.ReasonParseError, "package-lock.json")
	r.Add(domain.ReasonPolicyFail, "kev-block") // duplicate
	if r.Code() != domain.ExitIncomplete {
		t.Fatalf("code = %d, want 3: policy failure must not hide incomplete coverage", r.Code())
	}
	if n := len(r.Reasons()); n != 2 {
		t.Fatalf("reasons = %d, want 2 (duplicates collapsed)", n)
	}
	r.Add(domain.ReasonUsageError, "")
	if r.Code() != domain.ExitUsage {
		t.Fatalf("code = %d, want 2", r.Code())
	}
	// Every reason stays visible even though only one exit code wins.
	got := r.Reasons()
	if got[0].Code != domain.ReasonPolicyFail || got[1].Code != domain.ReasonParseError || got[2].Code != domain.ReasonUsageError {
		t.Fatalf("reasons out of order: %+v", got)
	}
}

func TestResultUnknownReasonFailsClosed(t *testing.T) {
	var r Result
	r.Add(domain.ReasonPolicyFail, "")
	r.Add("SOMETHING_NEW", "")
	if r.Code() != domain.ExitIncomplete {
		t.Fatalf("code = %d, want 3", r.Code())
	}
}

func TestAddExitReasons(t *testing.T) {
	var r Result
	r.AddExitReasons([]domain.ExitReason{
		{Code: domain.ReasonDBMissing},
		{Code: domain.ReasonPolicyFail, Subject: "kev-block"},
	})
	want := []Reason{
		{Code: domain.ReasonDBMissing, Exit: domain.ExitIncomplete},
		{Code: domain.ReasonPolicyFail, Exit: domain.ExitPolicyFail, Message: "kev-block"},
	}
	got := r.Reasons()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("reasons = %+v, want %+v", got, want)
	}
	if r.Code() != domain.ResolveExitCode([]domain.ExitReason{{Code: domain.ReasonDBMissing}, {Code: domain.ReasonPolicyFail}}) {
		t.Fatal("Result.Code disagrees with domain.ResolveExitCode")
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
	r.Add(domain.ReasonDBStale, "database is 5 days old")
	r.Add(domain.ReasonPolicyFail, "")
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
			r.Add(domain.ReasonParseError, fmt.Sprint("file ", i))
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
		want domain.ExitCode
		why  domain.ReasonCode
	}{
		{"nil", nil, domain.ExitOK, ""},
		{"usage", New(domain.ReasonUsageError, errors.New("bad flag")), domain.ExitUsage, domain.ReasonUsageError},
		{"wrapped usage", fmt.Errorf("ctx: %w", New(domain.ReasonConfigInvalid, errors.New("x"))), domain.ExitUsage, domain.ReasonConfigInvalid},
		{"policy", New(domain.ReasonPolicyFail, nil), domain.ExitPolicyFail, domain.ReasonPolicyFail},
		{"db missing", New(domain.ReasonDBMissing, nil), domain.ExitIncomplete, domain.ReasonDBMissing},
		{"canceled", fmt.Errorf("scan: %w", context.Canceled), domain.ExitIncomplete, domain.ReasonInterrupted},
		{"plain", errors.New("boom"), domain.ExitIncomplete, domain.ReasonInternalError},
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
	if New(domain.ReasonPolicyFail, nil).Error() != "POLICY_FAIL" {
		t.Error("Error() without cause should return the reason code")
	}
}
