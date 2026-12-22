// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"fmt"
	"slices"
)

// enumName returns names[i], or a diagnostic string for out-of-range values.
func enumName(typ string, names []string, i int) string {
	if i < 0 || i >= len(names) {
		return fmt.Sprintf("%s(%d)", typ, i)
	}
	return names[i]
}

// enumMarshal returns names[i] as text, or an error for out-of-range values.
func enumMarshal(typ string, names []string, i int) ([]byte, error) {
	if i < 0 || i >= len(names) {
		return nil, fmt.Errorf("invalid %s %d", typ, i)
	}
	return []byte(names[i]), nil
}

// enumParse returns the index of s in names.
func enumParse(typ string, names []string, s string) (int, error) {
	i := slices.Index(names, s)
	if i < 0 {
		return 0, fmt.Errorf("unknown %s %q", typ, s)
	}
	return i, nil
}
