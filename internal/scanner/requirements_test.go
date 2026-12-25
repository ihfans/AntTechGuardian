// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"slices"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Equal declarations are reported once, but none of the registries that they
// ask gets lost, whatever their order.
func TestCollectRequirementsRegistries(t *testing.T) {
	req := func(name string, regs ...string) domain.Requirement {
		return domain.Requirement{Name: name, Kind: domain.RequirementRegistry, Registries: regs, Location: domain.Location{Path: "Cargo.toml"}}
	}
	reqs := []domain.Requirement{req("a", "https://y.example.invalid"), req("b"), req("a", "https://x.example.invalid"), req("a"), req("b")}
	for range 2 {
		got := collectRequirements([]*domain.ParseResult{{Requirements: reqs}})
		if len(got) != 2 || !slices.Equal(got[0].Registries, []string{"", "https://x.example.invalid", "https://y.example.invalid"}) || got[1].Registries != nil {
			t.Errorf("collected %+v", got)
		}
		slices.Reverse(reqs)
	}
	if len(reqs[0].Registries) != 1 {
		t.Error("the input was changed")
	}
}
