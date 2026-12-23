// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// ackConfig returns an .antguard.yaml acknowledging each path until the
// given expiry.
func ackConfig(entries ...string) string {
	var b strings.Builder
	b.WriteString("scope:\n  acknowledge_unsupported:\n")
	for i := 0; i+1 < len(entries); i += 2 {
		fmt.Fprintf(&b, "    - path: %s\n      reason: Ruby is not supported yet\n      expires: %s\n", entries[i], entries[i+1])
	}
	return b.String()
}

func day(offset int) string {
	return time.Now().UTC().AddDate(0, 0, offset).Format(time.DateOnly)
}

func TestScanAcknowledgedUnsupportedPasses(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"legacy/Gemfile.lock": "GEM\n",
		".antguard.yaml":      ackConfig("legacy/Gemfile.lock", day(30)),
	}, temprepo.Options{})

	r := scanIn(t, dir, "scan", "--output", "json")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d, want 0; stderr: %s", r.code, r.stderr)
	}
	rep := decodeScan(t, r)
	// The gap stays visible: coverage is not complete, but accepted.
	if rep.Coverage.Complete || rep.Summary.Gaps != 1 || rep.Summary.Acknowledged != 1 || len(rep.Exit.Reasons) != 0 {
		t.Errorf("summary %+v coverage %+v exit %+v", rep.Summary, rep.Coverage, rep.Exit)
	}
	f := rep.Coverage.Files[0]
	if f.Status != "unsupported" || f.Acknowledgement == nil || f.Acknowledgement.Expired ||
		f.Acknowledgement.Reason != "Ruby is not supported yet" || f.Acknowledgement.Expires != day(30)+"T00:00:00Z" {
		t.Errorf("file = %+v, ack = %+v", f, f.Acknowledgement)
	}
	want := []scanAck{{Path: "legacy/Gemfile.lock", Reason: "Ruby is not supported yet", Expires: day(30) + "T00:00:00Z", Status: ackApplied}}
	if diff := cmp.Diff(want, rep.Acknowledgements); diff != "" {
		t.Errorf("acknowledgements (-want +got):\n%s", diff)
	}

	r = scanIn(t, dir, "scan")
	for _, s := range []string{
		"of which 1 acknowledged",
		"Acknowledged coverage gaps",
		"legacy/Gemfile.lock: Ruby is not supported yet (expires " + day(30) + ")",
		"except 1 acknowledged unsupported files",
	} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("text lacks %q:\n%s", s, r.stdout)
		}
	}
	if r.code != domain.ExitOK || strings.Contains(r.stdout, "Coverage gaps:") {
		t.Errorf("text: exit %d, acknowledged file listed as an open gap:\n%s", r.code, r.stdout)
	}

	r = scanIn(t, dir, "--lang", "id", "scan")
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "Celah cakupan yang diakui") {
		t.Errorf("id: exit %d\n%s", r.code, r.stdout)
	}
}

func TestScanExpiredAcknowledgementFailsClosed(t *testing.T) {
	for _, expires := range []string{day(0), day(-1)} {
		t.Run(expires, func(t *testing.T) {
			dir := temprepo.New(t, map[string]string{
				"Gemfile.lock":   "GEM\n",
				".antguard.yaml": ackConfig("Gemfile.lock", expires),
			}, temprepo.Options{})

			r := scanIn(t, dir, "scan", "--output", "json")
			if r.code != domain.ExitIncomplete {
				t.Fatalf("exit %d, want 3; stderr: %s", r.code, r.stderr)
			}
			rep := decodeScan(t, r)
			if len(rep.Exit.Reasons) != 1 || rep.Exit.Reasons[0].Code != domain.ReasonCoverageUnsupported ||
				rep.Summary.Acknowledged != 0 || rep.Acknowledgements[0].Status != ackExpired ||
				rep.Coverage.Files[0].Acknowledgement == nil || !rep.Coverage.Files[0].Acknowledgement.Expired {
				t.Errorf("exit %+v summary %+v acks %+v files %+v", rep.Exit, rep.Summary, rep.Acknowledgements, rep.Coverage.Files)
			}

			r = scanIn(t, dir, "scan")
			if r.code != domain.ExitIncomplete || !strings.Contains(r.stdout, "acknowledgement expired on "+expires) {
				t.Errorf("text: exit %d\n%s", r.code, r.stdout)
			}
		})
	}
}

// TestScanAcknowledgementCannotHideOtherGaps: an acknowledgement only
// covers an unsupported file with exactly its path. Parse errors, other
// files and other directories still fail the scan, and entries that do not
// apply are reported.
func TestScanAcknowledgementCannotHideOtherGaps(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"Gemfile.lock":          "GEM\n",
		"sub/Gemfile.lock":      "GEM\n",
		"web/package-lock.json": "{ not json",
		"go.mod":                "module example.com/m\n\ngo 1.22\n",
		".antguard.yaml": ackConfig(
			"Gemfile.lock", day(30),
			"web/package-lock.json", day(30),
			"go.mod", day(30),
			"missing/Gemfile.lock", day(30),
		),
	}, temprepo.Options{})

	r := scanIn(t, dir, "scan", "--output", "json")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("exit %d, want 3; stderr: %s", r.code, r.stderr)
	}
	rep := decodeScan(t, r)
	var reasons []string
	for _, e := range rep.Exit.Reasons {
		reasons = append(reasons, string(e.Code)+" "+e.Message)
	}
	wantReasons := []string{"COVERAGE_UNSUPPORTED sub/Gemfile.lock", "PARSE_ERROR web/package-lock.json"}
	if diff := cmp.Diff(wantReasons, reasons); diff != "" {
		t.Errorf("exit reasons (-want +got):\n%s", diff)
	}
	statuses := map[string]string{}
	for _, a := range rep.Acknowledgements {
		statuses[a.Path] = a.Status
	}
	wantStatuses := map[string]string{
		"Gemfile.lock":          ackApplied,
		"web/package-lock.json": ackParseError,
		"go.mod":                ackScanned,
		"missing/Gemfile.lock":  ackNotFound,
	}
	if diff := cmp.Diff(wantStatuses, statuses); diff != "" {
		t.Errorf("acknowledgement statuses (-want +got):\n%s", diff)
	}
	for _, f := range rep.Coverage.Files {
		if (f.Acknowledgement != nil) != (f.Path == "Gemfile.lock") {
			t.Errorf("%s: acknowledgement = %+v", f.Path, f.Acknowledgement)
		}
	}

	r = scanIn(t, dir, "scan")
	for _, s := range []string{
		"Acknowledgements that do not apply",
		"web/package-lock.json: the file failed to parse; parse errors cannot be acknowledged",
		"go.mod: the file is supported and was scanned",
		"missing/Gemfile.lock: no file with this path was found",
	} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("text lacks %q:\n%s", s, r.stdout)
		}
	}
}

func TestScanAcknowledgementConfigErrors(t *testing.T) {
	tests := []struct {
		name, config, want string
	}{
		{"longer than 90 days", ackConfig("Gemfile.lock", day(92)), "more than 90 days from now"},
		{"missing reason", "scope:\n  acknowledge_unsupported:\n    - path: Gemfile.lock\n      expires: " + day(30) + "\n", "reason is required"},
		{"missing expiry", "scope:\n  acknowledge_unsupported:\n    - path: Gemfile.lock\n      reason: later\n", "expires is required"},
		{"path outside the target", ackConfig("../Gemfile.lock", day(30)), "not a clean path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := temprepo.New(t, map[string]string{"Gemfile.lock": "GEM\n", ".antguard.yaml": tt.config}, temprepo.Options{})
			r := scanIn(t, dir, "scan", "--output", "json")
			if r.code != domain.ExitUsage || !strings.Contains(r.stderr, tt.want) {
				t.Errorf("exit %d, want 2 with %q; stderr: %s", r.code, tt.want, r.stderr)
			}
			if r.stdout != "" {
				t.Errorf("a report was written for an invalid configuration:\n%s", r.stdout)
			}
		})
	}
	// The date 90 days ahead is still accepted.
	dir := temprepo.New(t, map[string]string{"Gemfile.lock": "GEM\n", ".antguard.yaml": ackConfig("Gemfile.lock", day(90))}, temprepo.Options{})
	if r := scanIn(t, dir, "scan"); r.code != domain.ExitOK {
		t.Errorf("90 days: exit %d; stderr: %s", r.code, r.stderr)
	}
}
