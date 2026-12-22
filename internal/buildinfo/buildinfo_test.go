// SPDX-License-Identifier: AGPL-3.0-or-later

package buildinfo

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	toolchain := &debug.BuildInfo{
		GoVersion: "go1.26.1",
		Main:      debug.Module{Version: "v0.2.0"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "0123456789abcdef0123"},
			{Key: "vcs.time", Value: "2026-12-01T00:00:00Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}

	tests := []struct {
		name    string
		v, c, d string
		bi      *debug.BuildInfo
		want    Info
	}{
		{
			name: "no information falls back to dev version",
			want: Info{Version: devVersion},
		},
		{
			name: "devel main module is not a version",
			bi:   &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}},
			want: Info{Version: devVersion},
		},
		{
			name: "toolchain information fills gaps",
			bi:   toolchain,
			want: Info{Version: "v0.2.0", Commit: "0123456789abcdef0123", Date: "2026-12-01T00:00:00Z", GoVersion: "go1.26.1", Modified: true},
		},
		{
			name: "link-time values win",
			v:    "1.0.0", c: "abc", d: "2026-12-22",
			bi:   toolchain,
			want: Info{Version: "1.0.0", Commit: "abc", Date: "2026-12-22", GoVersion: "go1.26.1", Modified: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolve(tt.v, tt.c, tt.d, tt.bi)
			if got.Platform == "" {
				t.Fatal("platform must always be set")
			}
			if tt.want.GoVersion == "" {
				tt.want.GoVersion = got.GoVersion // runtime value, not under test
			}
			tt.want.Platform = got.Platform
			if got != tt.want {
				t.Errorf("resolve() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestInfoString(t *testing.T) {
	i := Info{Version: "1.2.3", Commit: "0123456789abcdef", Date: "2026-12-22", GoVersion: "go1.26.1", Platform: "linux/amd64", Modified: true}
	got := i.String()
	want := "antguard 1.2.3 (go1.26.1, linux/amd64) commit 0123456789ab-dirty built 2026-12-22"
	if got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}

	minimal := Info{Version: devVersion, GoVersion: "go1.26.1", Platform: "darwin/arm64"}.String()
	if strings.Contains(minimal, "commit") || strings.Contains(minimal, "built") {
		t.Errorf("String() without commit/date must omit them: %q", minimal)
	}
}

func TestGet(t *testing.T) {
	if Get().Version == "" {
		t.Fatal("Get().Version must never be empty")
	}
}
