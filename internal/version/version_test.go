// SPDX-License-Identifier: AGPL-3.0-or-later

package version

import (
	"errors"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestForEcosystem(t *testing.T) {
	for _, e := range []domain.Ecosystem{domain.EcosystemGo, domain.EcosystemNPM, domain.EcosystemCratesIO, domain.EcosystemPyPI, domain.EcosystemGitHubActions} {
		c, err := ForEcosystem(e)
		if err != nil {
			t.Fatalf("ForEcosystem(%q): %v", e, err)
		}
		if c.Ecosystem() != e {
			t.Errorf("ForEcosystem(%q).Ecosystem() = %q", e, c.Ecosystem())
		}
		if _, err := c.Compare("1.0.0", "not a version"); err == nil {
			t.Errorf("%q comparator accepted an invalid version", e)
		}
	}
	for _, e := range []domain.Ecosystem{domain.EcosystemMaven, "", "Unknown"} {
		if _, err := ForEcosystem(e); !errors.Is(err, ErrUnsupportedEcosystem) {
			t.Errorf("ForEcosystem(%q) error = %v, want ErrUnsupportedEcosystem", e, err)
		}
	}
}
