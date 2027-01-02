// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// classicRCName is the configuration file of Yarn 1. Later releases do not
// read it.
const classicRCName = ".yarnrc"

// classicRegistries returns the registries that the .npmrc and .yarnrc files in
// dir and its parent directories name. Yarn 1 merges the files of each name up
// the file tree, where the nearest one wins, and asks .yarnrc only for what no
// .npmrc sets (https://github.com/yarnpkg/yarn/blob/master/src/registries/npm-registry.js,
// getPossibleConfigLocations and getRegistry). All are returned, because a name
// that one of them sends to another registry can be private.
func classicRegistries(fsys fs.FS, dir string) []domain.RegistryRef {
	return append(upwards(fsys, dir, npm.ConfigRegistries), upwards(fsys, dir, yarnrcFile)...)
}

// yarnrcFile returns the registries of the .yarnrc in dir.
func yarnrcFile(fsys fs.FS, dir string) []domain.RegistryRef {
	p := path.Join(dir, classicRCName)
	data, err := fs.ReadFile(fsys, p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil || len(data) > maxRCSize:
		return []domain.RegistryRef{npm.ConfigRegistry(p, 0, "", "")}
	}
	return yarnrcRegistries(p, data)
}

// yarnrcRegistries reads the keys "registry" and "@scope:registry", and the
// command line option --registry, which the file can set for all commands or
// for one ("--install.registry"). Like [npm.ConfigRegistries] it returns no
// other setting and no error: a file that cannot be read gives a reference
// without URL.
func yarnrcRegistries(file string, data []byte) []domain.RegistryRef {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	settings, ok := classicSettings(data)
	if !ok {
		// Yarn 1 tries YAML when its own format does not fit.
		if settings, ok = yamlSettings(data); !ok {
			return []domain.RegistryRef{npm.ConfigRegistry(file, 0, "", "")}
		}
	}
	var out []domain.RegistryRef
	for _, s := range settings {
		scope, value, ok := registrySetting(s.key, s.value)
		if ok && value != "" {
			out = append(out, npm.ConfigRegistry(file, s.line, scope, value))
		}
	}
	return out
}

// setting is one top-level setting of a .yarnrc.
type setting struct {
	line       int
	key, value string
}

// registrySetting tells whether a setting names a registry, and for which
// scope.
func registrySetting(key, value string) (scope, url string, ok bool) {
	if option, isOption := strings.CutPrefix(key, "--"); isOption {
		if command, rest, found := strings.Cut(option, "."); found && command != "" && !strings.Contains(command, "=") {
			option = rest
		}
		if url, ok = strings.CutPrefix(option, "registry="); ok {
			return "", url, true
		}
		return "", value, option == "registry"
	}
	if key == "registry" {
		return "", value, true
	}
	scope, ok = strings.CutSuffix(key, ":registry")
	return scope, value, ok && strings.HasPrefix(scope, "@")
}

// yamlSettings reads the top level of a YAML mapping.
func yamlSettings(data []byte) ([]setting, bool) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc, more yaml.Node
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode || !errors.Is(dec.Decode(&more), io.EOF) {
		return nil, false
	}
	var out []setting
	pairs := doc.Content[0].Content
	for i := 0; i+1 < len(pairs); i += 2 {
		k, v := pairs[i], pairs[i+1]
		if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" {
			return nil, false
		}
		if v.Kind == yaml.ScalarNode {
			out = append(out, setting{k.Line, k.Value, v.Value})
		} else if _, _, ok := registrySetting(k.Value, ""); ok {
			return nil, false
		}
	}
	return out, true
}

// classicSettings reads the format that .yarnrc shares with the lockfile of
// Yarn 1, as far as Yarn accepts it: more than [v1Tree] does, since people
// write this file. Settings in an indented block are checked but not returned,
// because they belong to another setting.
func classicSettings(data []byte) ([]setting, bool) {
	var out []setting
	s := rcScanner{data: data, line: 1}
	nested := false
	for {
		tok := s.next()
		switch tok.kind {
		case rcEOF:
			return out, true
		case rcNewline:
			nested = false
			continue
		case rcIndent:
			nested = true
			continue
		case rcString:
		default:
			return nil, false
		}
		keys := []rcToken{tok}
		for tok = s.next(); tok.kind == rcComma; tok = s.next() {
			if tok = s.next(); tok.kind != rcString {
				return nil, false
			}
			keys = append(keys, tok)
		}
		colon := tok.kind == rcColon
		if colon {
			tok = s.next()
		}
		switch {
		case tok.kind == rcString || tok.kind == rcLiteral:
			for _, k := range keys {
				if !nested {
					out = append(out, setting{k.line, k.text, tok.text})
				}
			}
		case colon && tok.kind == rcEOF:
			return out, true
		case colon && tok.kind == rcNewline:
			nested = false // the block follows
		default:
			return nil, false
		}
	}
}

type rcKind int

const (
	rcInvalid rcKind = iota
	rcEOF
	rcNewline
	rcIndent
	rcString
	rcLiteral // a number or a boolean
	rcColon
	rcComma
)

type rcToken struct {
	kind rcKind
	text string
	line int
}

// rcScanner splits a file into the tokens of Yarn 1. Comments are left out.
type rcScanner struct {
	data    []byte
	line    int
	atStart bool // of a line other than the first one
}

func (s *rcScanner) next() rcToken {
	for len(s.data) > 0 {
		atStart := s.atStart
		s.atStart = false
		tok := rcToken{line: s.line}
		n := 1
		switch c := s.data[0]; {
		case c == '\n' || c == '\r':
			if bytes.HasPrefix(s.data, []byte("\r\n")) {
				n = 2
			}
			tok.kind, s.atStart = rcNewline, true
			s.line++
		case c == '#':
			if n = bytes.IndexByte(s.data, '\n'); n < 0 {
				n = len(s.data)
			}
			s.data = s.data[n:]
			continue
		case c == ' ':
			n = len(s.data) - len(bytes.TrimLeft(s.data, " "))
			if !atStart {
				s.data = s.data[n:]
				continue
			}
			if n%2 == 0 {
				tok.kind = rcIndent
			}
		case c == '"':
			if n = quotedLen(s.data); json.Unmarshal(s.data[:n], &tok.text) == nil {
				tok.kind = rcString
			}
		case c >= '0' && c <= '9':
			n = len(s.data) - len(bytes.TrimLeft(s.data, "0123456789"))
			tok.kind, tok.text = rcLiteral, string(s.data[:n])
		case bytes.HasPrefix(s.data, []byte("true")), bytes.HasPrefix(s.data, []byte("false")):
			n = bytes.IndexByte(s.data, 'e') + 1
			tok.kind, tok.text = rcLiteral, string(s.data[:n])
		case c == ':':
			tok.kind = rcColon
		case c == ',':
			tok.kind = rcComma
		case bareStart(c):
			if n = bytes.IndexAny(s.data, ": \n\r,"); n < 0 {
				n = len(s.data)
			}
			tok.kind, tok.text = rcString, string(s.data[:n])
		}
		s.data = s.data[n:]
		return tok
	}
	return rcToken{kind: rcEOF, line: s.line}
}

// quotedLen returns the length of the JSON string at the start of s.
func quotedLen(s []byte) int {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(s)
}
