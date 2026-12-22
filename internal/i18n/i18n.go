// SPDX-License-Identifier: AGPL-3.0-or-later

// Package i18n translates user-facing antguard strings using the catalogs
// embedded from the locales directory.
package i18n

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
	goi18n "github.com/nicksnyder/go-i18n/v2/i18n"
	"golang.org/x/text/language"

	"github.com/ihfans/AntTechGuardian/locales"
)

// Default is the fallback language.
const Default = "en"

// official lists the languages whose catalogs must be complete.
var official = []string{"en", "id"}

// Supported returns the official interface languages.
func Supported() []string { return slices.Clone(official) }

// IsSupported reports whether lang is an official language code.
func IsSupported(lang string) bool { return slices.Contains(official, lang) }

// Normalize reduces a locale such as "id_ID.UTF-8", "en-US" or "id" to
// its lowercase base language code. It returns "" for empty input and for
// the "C"/"POSIX" locales, which carry no language preference.
func Normalize(locale string) string {
	s := strings.TrimSpace(locale)
	if i := strings.IndexAny(s, ".@"); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexAny(s, "_-"); i >= 0 {
		s = s[:i]
	}
	s = strings.ToLower(s)
	switch s {
	case "", "c", "posix":
		return ""
	case "in": // legacy ISO 639 code for Indonesian, still used by some systems
		return "id"
	}
	return s
}

// Detect picks the interface language from the POSIX locale variables.
// Like the C library, the first non-empty variable among LC_ALL,
// LC_MESSAGES and LANG decides. Unsupported or missing locales fall back to
// Default.
func Detect(getenv func(string) string) string {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		v := getenv(key)
		if v == "" {
			continue
		}
		if lang := Normalize(v); IsSupported(lang) {
			return lang
		}
		return Default
	}
	return Default
}

var loadBundle = sync.OnceValues(func() (*goi18n.Bundle, error) {
	return newBundle(locales.FS)
})

// newBundle parses every <lang>/<feature>.toml file of fsys.
func newBundle(fsys fs.FS) (*goi18n.Bundle, error) {
	b := goi18n.NewBundle(language.English)
	files, err := fs.Glob(fsys, "*/*.toml")
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("i18n: no catalogs found")
	}
	for _, f := range files {
		tag, err := language.Parse(path.Dir(f))
		if err != nil {
			return nil, fmt.Errorf("i18n: %s: %w", f, err)
		}
		buf, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		msgs, err := goi18n.ParseMessageBytes(buf, toml.Unmarshal)
		if err != nil {
			return nil, fmt.Errorf("i18n: %s: %w", f, err)
		}
		if err := b.AddMessages(tag, msgs...); err != nil {
			return nil, fmt.Errorf("i18n: %s: %w", f, err)
		}
	}
	return b, nil
}

// Localizer renders messages in one language with English fallback.
type Localizer struct {
	lang string
	loc  *goi18n.Localizer

	mu      sync.Mutex
	missing map[string]struct{}
}

// New returns a localizer for lang. Unsupported languages use Default.
func New(lang string) (*Localizer, error) {
	b, err := loadBundle()
	if err != nil {
		return nil, err
	}
	if !IsSupported(lang) {
		lang = Default
	}
	return &Localizer{
		lang:    lang,
		loc:     goi18n.NewLocalizer(b, lang, Default),
		missing: map[string]struct{}{},
	}, nil
}

// Lang returns the language code in use.
func (l *Localizer) Lang() string { return l.lang }

// T returns the message id rendered with the optional template data.
// A message missing from every catalog renders as its id and is recorded,
// see Missing.
func (l *Localizer) T(id string, data ...map[string]any) string {
	cfg := &goi18n.LocalizeConfig{MessageID: id}
	if len(data) > 0 {
		cfg.TemplateData = data[0]
	}
	s, err := l.loc.Localize(cfg)
	if err != nil || s == "" {
		l.mu.Lock()
		l.missing[id] = struct{}{}
		l.mu.Unlock()
		if s == "" {
			return id
		}
	}
	return s
}

// Missing returns the ids requested through T that no catalog defines.
func (l *Localizer) Missing() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.missing))
	for id := range l.missing {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}
