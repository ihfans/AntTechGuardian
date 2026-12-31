// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ihfans/AntTechGuardian/internal/config"
)

const (
	// maxListedWarnings is how many ignored settings are printed.
	maxListedWarnings = 20
	// maxWarningName bounds the length of a name in a warning.
	maxWarningName = 100
)

// configWarning is a setting that has no effect, in a JSON report. It never
// holds the value of the setting.
type configWarning struct {
	// Code is one of the Warn constants of package config.
	Code string `json:"code"`
	// File is relative to the working directory, or only the file name when
	// it is elsewhere.
	File string `json:"file,omitempty"`
	// Name is the key or the environment variable.
	Name string `json:"name,omitempty"`
	// Suggestion is what is probably meant.
	Suggestion string `json:"suggestion,omitempty"`
}

// configWarnings returns the ignored settings of this run for a report.
func (a *app) configWarnings() []configWarning {
	var out []configWarning
	for _, w := range a.ignored {
		cw := configWarning{Code: w.Code, Name: shortName(w.Name), Suggestion: w.Suggestion}
		if w.File != "" {
			cw.File = a.reportTarget(w.File)
		}
		out = append(out, cw)
	}
	return out
}

// warnIgnored records settings that have no effect and prints them to
// stderr. They do not change the exit code.
func (a *app) warnIgnored(warnings ...config.Warning) {
	a.ignored = append(a.ignored, warnings...)
	for i, w := range warnings {
		if i == maxListedWarnings {
			a.printWarning(a.status, a.loc.T("cfg_warn_more", map[string]any{"Count": len(warnings) - i}))
			return
		}
		a.printWarning(a.status, a.ignoredText(w))
	}
}

func (a *app) ignoredText(w config.Warning) string {
	data := map[string]any{"File": quote(w.File), "Name": quote(shortName(w.Name)), "Suggestion": quote(w.Suggestion)}
	switch w.Code {
	case config.WarnDottedKey:
		data["Section"], _, _ = strings.Cut(w.Name, ".")
		return a.loc.T("cfg_warn_dotted_key", data)
	case config.WarnFileOnly:
		return a.loc.T("cfg_warn_file_only", data)
	case config.WarnNotFromFile:
		return a.loc.T("cfg_warn_not_from_file", data)
	case config.WarnUnusedFile:
		if a.flags.config != "" || a.inv.getenv(config.EnvConfig) != "" {
			return a.loc.T("cfg_warn_unused_file_explicit", data)
		}
		return a.loc.T("cfg_warn_unused_file", data)
	case config.WarnFileName:
		if a.cfg.File != "" {
			return a.loc.T("cfg_warn_file_name_both", data)
		}
		return a.loc.T("cfg_warn_file_name", data)
	case config.WarnUnknownVariable:
		if w.Suggestion != "" {
			return a.loc.T("cfg_warn_unknown_variable_suggestion", data)
		}
		return a.loc.T("cfg_warn_unknown_variable", data)
	}
	if w.Suggestion != "" {
		return a.loc.T("cfg_warn_unknown_key_suggestion", data)
	}
	return a.loc.T("cfg_warn_unknown_key", data)
}

// warnUnusedConfig reports a configuration file in the scanned directory
// that is not the one in use. It is not read: a scanned project must not
// decide how it is scanned unless the user says so.
func (a *app) warnUnusedConfig(target string) {
	for _, name := range []string{config.DefaultFile, config.MisnamedFile} {
		file := filepath.Join(a.targetDir(target), name)
		info, err := os.Lstat(file)
		if err != nil || info.IsDir() {
			continue
		}
		if a.cfg.File != "" && sameFile(a.targetDir(a.cfg.File), file) {
			continue
		}
		if slices.ContainsFunc(a.ignored, func(w config.Warning) bool {
			return w.Code == config.WarnFileName && sameFile(w.File, file)
		}) {
			continue // Reported with a better explanation.
		}
		a.warnIgnored(config.Warning{Code: config.WarnUnusedFile, File: filepath.Join(target, name)})
	}
}

func sameFile(a, b string) bool {
	var infos [2]fs.FileInfo
	for i, p := range []string{a, b} {
		info, err := os.Stat(p)
		if err != nil {
			return false
		}
		infos[i] = info
	}
	return os.SameFile(infos[0], infos[1])
}

// shortName cuts a name that is too long for a message.
func shortName(s string) string {
	if utf8.RuneCountInString(s) <= maxWarningName {
		return s
	}
	return string([]rune(s)[:maxWarningName]) + "..."
}
