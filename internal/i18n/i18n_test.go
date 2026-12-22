// SPDX-License-Identifier: AGPL-3.0-or-later

package i18n

import (
	"io/fs"
	"path"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/locales"
)

func TestNormalize(t *testing.T) {
	tests := map[string]string{
		"":            "",
		"C":           "",
		"C.UTF-8":     "",
		"POSIX":       "",
		"en":          "en",
		"en_US.UTF-8": "en",
		"id_ID.UTF-8": "id",
		"id-ID":       "id",
		"ID":          "id",
		"in_ID":       "id",
		"de_DE@euro":  "de",
		"id_ID.utf8":  "id",
	}
	for in, want := range tests {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDetect(t *testing.T) {
	tests := []struct {
		env  map[string]string
		want string
	}{
		{nil, "en"},
		{map[string]string{"LANG": "id_ID.UTF-8"}, "id"},
		{map[string]string{"LANG": "fr_FR.UTF-8"}, "en"},
		{map[string]string{"LANG": "id_ID.UTF-8", "LC_ALL": "en_US.UTF-8"}, "en"},
		{map[string]string{"LANG": "en_US.UTF-8", "LC_MESSAGES": "id_ID"}, "id"},
		// The first set variable decides, even when unsupported.
		{map[string]string{"LANG": "id_ID", "LC_ALL": "fr_FR"}, "en"},
		{map[string]string{"LC_ALL": "C", "LANG": "id_ID"}, "en"},
	}
	for _, tt := range tests {
		if got := Detect(func(k string) string { return tt.env[k] }); got != tt.want {
			t.Errorf("Detect(%v) = %q, want %q", tt.env, got, tt.want)
		}
	}
}

func TestLocalizer(t *testing.T) {
	for _, lang := range Supported() {
		l, err := New(lang)
		if err != nil {
			t.Fatal(err)
		}
		if l.Lang() != lang {
			t.Errorf("Lang() = %q, want %q", l.Lang(), lang)
		}
		got := l.T("flag_help", map[string]any{"Command": "antguard"})
		if got == "flag_help" || got == "" {
			t.Errorf("%s: flag_help not translated: %q", lang, got)
		}
		if len(l.Missing()) != 0 {
			t.Errorf("%s: unexpected missing: %v", lang, l.Missing())
		}
	}

	en, _ := New("en")
	id, _ := New("id")
	if en.T("usage_heading") == id.T("usage_heading") {
		t.Error("English and Indonesian headings should differ")
	}

	fallback, err := New("fr")
	if err != nil {
		t.Fatal(err)
	}
	if fallback.Lang() != Default {
		t.Errorf("unsupported language should fall back to %q, got %q", Default, fallback.Lang())
	}

	if got := en.T("no_such_message"); got != "no_such_message" {
		t.Errorf("missing message rendered as %q", got)
	}
	if m := en.Missing(); len(m) != 1 || m[0] != "no_such_message" {
		t.Errorf("Missing() = %v", m)
	}
}

func TestNewBundleErrors(t *testing.T) {
	if _, err := newBundle(fstest.MapFS{}); err == nil {
		t.Error("expected error for empty catalog set")
	}
	bad := fstest.MapFS{"en/x.toml": {Data: []byte("a = [")}}
	if _, err := newBundle(bad); err == nil {
		t.Error("expected error for malformed TOML")
	}
	badLang := fstest.MapFS{"not a tag!/x.toml": {Data: []byte(`a = "b"`)}}
	if _, err := newBundle(badLang); err == nil {
		t.Error("expected error for invalid language directory")
	}
}

func TestSupportedMatchesCatalogs(t *testing.T) {
	// Every official language must ship catalogs.
	files, err := fs.Glob(locales.FS, "*/*.toml")
	if err != nil {
		t.Fatal(err)
	}
	dirs := map[string]bool{}
	for _, f := range files {
		dirs[path.Dir(f)] = true
	}
	for _, lang := range Supported() {
		if !dirs[lang] {
			t.Errorf("official language %q has no catalogs", lang)
		}
	}
	if IsSupported("fr") {
		t.Error("fr is not an official language")
	}
}
