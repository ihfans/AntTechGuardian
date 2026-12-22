// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		args     []string
		wantCode int
		wantOut  string
		wantErr  string
	}{
		{args: []string{"version"}, wantCode: exitOK, wantOut: "antguard "},
		{args: []string{"--version"}, wantCode: exitOK, wantOut: "antguard "},
		{args: nil, wantCode: exitUsage, wantErr: "usage:"},
		{args: []string{"scan"}, wantCode: exitUsage, wantErr: "usage:"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(tt.args, &out, &errOut); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if !strings.HasPrefix(out.String(), tt.wantOut) {
				t.Errorf("stdout = %q, want prefix %q", out.String(), tt.wantOut)
			}
			if !strings.HasPrefix(errOut.String(), tt.wantErr) {
				t.Errorf("stderr = %q, want prefix %q", errOut.String(), tt.wantErr)
			}
		})
	}
}
