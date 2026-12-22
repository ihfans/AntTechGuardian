// SPDX-License-Identifier: AGPL-3.0-or-later

package locales_test

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/locales"
)

// FS is the embedded catalog tree under test.
var FS = locales.FS

// official are the languages the CLI advertises; each needs a complete
// catalog.
var official = i18n.Supported()

// placeholder matches template fields such as {{.Command}}.
var placeholder = regexp.MustCompile(`\{\{\s*\.([A-Za-z0-9_]+)`)

// catalog maps message ID to its "other" text.
type catalog map[string]string

func load(t *testing.T, file string) catalog {
	t.Helper()
	buf, err := fs.ReadFile(FS, file)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := toml.Unmarshal(buf, &raw); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	out := catalog{}
	for id, v := range raw {
		switch v := v.(type) {
		case string:
			out[id] = v
		case map[string]any:
			other, ok := v["other"].(string)
			if !ok {
				t.Errorf("%s: %s has no \"other\" form", file, id)
			}
			out[id] = other
		default:
			t.Errorf("%s: %s has unsupported type %T", file, id, v)
		}
	}
	return out
}

func placeholders(s string) []string {
	var out []string
	for _, m := range placeholder.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TestOfficialLanguagesComplete enforces that every official language has
// the same catalog files, the same message IDs, non-empty translations and
// the same template placeholders as English.
func TestOfficialLanguagesComplete(t *testing.T) {
	features, err := fs.Glob(FS, "en/*.toml")
	if err != nil || len(features) == 0 {
		t.Fatalf("no English catalogs: %v", err)
	}
	for _, lang := range official {
		files, _ := fs.Glob(FS, lang+"/*.toml")
		var names, want []string
		for _, f := range files {
			names = append(names, path.Base(f))
		}
		for _, f := range features {
			want = append(want, path.Base(f))
		}
		if !slices.Equal(names, want) {
			t.Errorf("%s: catalog files %v, want %v", lang, names, want)
		}
	}

	for _, enFile := range features {
		en := load(t, enFile)
		for _, lang := range official {
			file := lang + "/" + path.Base(enFile)
			cat := load(t, file)
			for id, text := range en {
				tr, ok := cat[id]
				if !ok {
					t.Errorf("%s: missing message %q", file, id)
					continue
				}
				if strings.TrimSpace(tr) == "" {
					t.Errorf("%s: empty message %q", file, id)
				}
				if a, b := placeholders(text), placeholders(tr); !slices.Equal(a, b) {
					t.Errorf("%s: %q uses placeholders %v, English uses %v", file, id, b, a)
				}
			}
			for id := range cat {
				if _, ok := en[id]; !ok {
					t.Errorf("%s: message %q does not exist in English", file, id)
				}
			}
		}
	}
}

// TestMessageIDsUnique ensures a message ID is defined in only one feature
// file per language, since all files share one namespace.
func TestMessageIDsUnique(t *testing.T) {
	dirs, err := fs.ReadDir(FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		files, _ := fs.Glob(FS, d.Name()+"/*.toml")
		owner := map[string]string{}
		for _, f := range files {
			for id := range load(t, f) {
				if prev, dup := owner[id]; dup {
					t.Errorf("message %q defined in both %s and %s", id, prev, f)
				}
				owner[id] = f
			}
		}
	}
}

// TestCatalogsCarryLicenseHeader keeps the SPDX header on catalog files.
func TestCatalogsCarryLicenseHeader(t *testing.T) {
	files, _ := fs.Glob(FS, "*/*.toml")
	for _, f := range files {
		buf, _ := fs.ReadFile(FS, f)
		if !strings.HasPrefix(string(buf), "# SPDX-License-Identifier: AGPL-3.0-or-later") {
			t.Errorf("%s: missing SPDX header", f)
		}
	}
}
