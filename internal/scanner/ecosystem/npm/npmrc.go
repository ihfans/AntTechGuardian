// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// npmrcName is the configuration file that npm, pnpm, Bun and Yarn 1 read
// from the directory of the project.
const npmrcName = ".npmrc"

// maxNpmrcSize bounds the configuration file.
const maxNpmrcSize = 1 << 20

// ConfigRegistries returns the registries that the .npmrc in dir names, so
// that they can be reported. They must never make a source trusted: whoever
// can change the lockfile can change this file too. No other setting is
// returned, since many of them are credentials, and no error, since its text
// could quote one: a file that cannot be read gives a reference without URL.
func ConfigRegistries(fsys fs.FS, dir string) []domain.RegistryRef {
	p := path.Join(dir, npmrcName)
	data, err := fs.ReadFile(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || len(data) > maxNpmrcSize {
		return []domain.RegistryRef{ConfigRegistry(p, 0, "", "")}
	}
	return npmrcRegistries(p, data)
}

// ConfigRegistry is the reference to a registry that a configuration file
// names for scope ("@acme"), or for every package when scope is empty; url is
// empty when the file could not be read.
func ConfigRegistry(file string, line int, scope, url string) domain.RegistryRef {
	return domain.RegistryRef{
		Ecosystem: domain.EcosystemNPM, Kind: domain.RegistryConfig, URL: url, Location: domain.Location{Path: file, Line: line}, Scope: scope,
	}
}

// configReaders holds the functions of [RegisterConfigRegistries].
var configReaders []func(fsys fs.FS, dir string) []domain.RegistryRef

// RegisterConfigRegistries adds a reader for a settings file that only another
// package manager reads. Like [ConfigRegistries], it returns the registries
// that apply to the project in dir, and no error. It is used for a
// package.json without a lockfile, which does not tell the package manager.
// It must be called from an init function.
func RegisterConfigRegistries(read func(fsys fs.FS, dir string) []domain.RegistryRef) {
	if read == nil {
		panic("npm: invalid settings reader registration")
	}
	configReaders = append(configReaders, read)
}

// allConfigRegistries returns the registries that the settings files of every
// package manager name for the project in dir.
func allConfigRegistries(fsys fs.FS, dir string) []domain.RegistryRef {
	out := ConfigRegistries(fsys, dir)
	for _, read := range configReaders {
		out = append(out, read(fsys, dir)...)
	}
	return out
}

// npmrcRegistries reads the INI format of npm: "key = value" lines, comments
// with ";" or "#", and optional quotes. Settings below a "[section]" are not
// top-level settings, so npm ignores them.
func npmrcRegistries(file string, data []byte) []domain.RegistryRef {
	var out []domain.RegistryRef
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	for i, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			break
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || line[0] == ';' || line[0] == '#' {
			continue
		}
		key = iniValue(key)
		scope, isScope := strings.CutSuffix(key, ":registry")
		switch {
		case key == "registry":
			scope = ""
		case !isScope || !strings.HasPrefix(scope, "@"):
			continue
		}
		if value = iniValue(value); value != "" {
			out = append(out, ConfigRegistry(file, i+1, scope, value))
		}
	}
	return out
}

// iniValue removes the quotes of a quoted value, and a comment after any
// other one.
func iniValue(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		var q string
		if s[0] == '"' && json.Unmarshal([]byte(s), &q) == nil {
			return strings.TrimSpace(q)
		}
		return strings.TrimSpace(s[1 : len(s)-1])
	}
	if i := strings.IndexAny(s, ";#"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
