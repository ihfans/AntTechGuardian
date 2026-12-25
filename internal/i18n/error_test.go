// SPDX-License-Identifier: AGPL-3.0-or-later

package i18n

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestErrorIsTranslated(t *testing.T) {
	id, err := New("id")
	if err != nil {
		t.Fatal(err)
	}
	required := NewError("cfg_required")
	nested := NewError("cfg_invalid_key", map[string]any{"Key": "db.max_age", "Error": NewError("cfg_age_zero", map[string]any{"Value": `"0s"`})})
	for _, tt := range []struct {
		err    error
		en, id string
	}{
		{required, "is required", "wajib diisi"},
		{nested, `invalid db.max_age: "0s" must be greater than zero`, `db.max_age tidak valid: "0s" harus lebih besar dari nol`},
		{fmt.Errorf("a.yaml: %w", errors.Join(fmt.Errorf("path %w", required), errors.New("plain"))), "a.yaml: path is required\nplain", "a.yaml: path wajib diisi\nplain"},
		{errors.New("plain"), "plain", "plain"},
		{fmt.Errorf("%w: suffix", required), "is required: suffix", "is required: suffix"},
	} {
		if got := tt.err.Error(); got != tt.en {
			t.Errorf("Error() = %q, want %q", got, tt.en)
		}
		if got := id.Err(tt.err); got != tt.id {
			t.Errorf("Err() = %q, want %q", got, tt.id)
		}
	}
	if id.Err(nil) != "" {
		t.Error("Err(nil) is not empty")
	}
	cause := errors.New("cause")
	if !errors.Is(NewError("cfg_yaml", map[string]any{"Error": cause}), cause) {
		t.Error("the quoted error is not unwrapped")
	}
}

// TestErrorMessagesExist checks every message ID given to NewError against
// the catalog.
func TestErrorMessagesExist(t *testing.T) {
	en, err := New("en")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`i18n\.NewError\("([a-z0-9_]+)"`)
	seen := 0
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join("..", "..", dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range re.FindAllStringSubmatch(string(src), -1) {
				seen++
				_ = en.T(m[1], map[string]any{})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 50 {
		t.Fatalf("only %d messages found; is the pattern still right?", seen)
	}
	if m := en.Missing(); len(m) > 0 {
		t.Errorf("message IDs used in code but missing from locales/en: %v", m)
	}
}
