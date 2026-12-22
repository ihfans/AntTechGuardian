// SPDX-License-Identifier: AGPL-3.0-or-later

// Package buildinfo exposes version metadata for antguard binaries.
//
// Release builds inject the values with -ldflags "-X". Builds made with
// "go install" fall back to the module information embedded by the Go
// toolchain, so the reported version is never silently empty.
package buildinfo

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Values injected at link time. They stay at their defaults for local builds.
var (
	version = ""
	commit  = ""
	date    = ""
)

// devVersion is reported when no version information is available at all.
const devVersion = "0.0.0-dev"

// Info describes the running binary.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit,omitempty"`
	Date      string `json:"date,omitempty"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform"`
	Modified  bool   `json:"modified,omitempty"`
}

// Get returns the build information of the running binary.
func Get() Info {
	bi, _ := debug.ReadBuildInfo()
	return resolve(version, commit, date, bi)
}

// resolve merges link-time values with toolchain build information.
// Link-time values win; toolchain values fill the gaps.
func resolve(v, c, d string, bi *debug.BuildInfo) Info {
	info := Info{
		Version:   v,
		Commit:    c,
		Date:      d,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
	if bi != nil {
		if bi.GoVersion != "" {
			info.GoVersion = bi.GoVersion
		}
		if info.Version == "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			info.Version = bi.Main.Version
		}
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if info.Commit == "" {
					info.Commit = s.Value
				}
			case "vcs.time":
				if info.Date == "" {
					info.Date = s.Value
				}
			case "vcs.modified":
				info.Modified = s.Value == "true"
			}
		}
	}
	if info.Version == "" {
		info.Version = devVersion
	}
	return info
}

// String renders a single-line, machine-stable summary.
func (i Info) String() string {
	s := fmt.Sprintf("antguard %s (%s, %s)", i.Version, i.GoVersion, i.Platform)
	if i.Commit != "" {
		c := i.Commit
		if len(c) > 12 {
			c = c[:12]
		}
		if i.Modified {
			c += "-dirty"
		}
		s += " commit " + c
	}
	if i.Date != "" {
		s += " built " + i.Date
	}
	return s
}
