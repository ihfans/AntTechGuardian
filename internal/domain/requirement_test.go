// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "testing"

func TestRequirementValidate(t *testing.T) {
	ok := Requirement{Ecosystem: EcosystemPyPI, Name: "a", Kind: RequirementRegistry, Location: Location{Path: "requirements.txt", Line: 3}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid requirement rejected: %v", err)
	}
	if ok.Resolved() {
		t.Error("requirement without package is resolved")
	}
	path := Requirement{Ecosystem: EcosystemPyPI, Kind: RequirementPath, Source: "./x", Location: Location{Path: "r.txt"}}
	if err := path.Validate(); err != nil {
		t.Errorf("nameless path requirement rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Requirement){
		"ecosystem":     func(r *Requirement) { r.Ecosystem = "nope" },
		"empty":         func(r *Requirement) { r.Name = "" },
		"kind":          func(r *Requirement) { r.Kind = "ftp" },
		"scope":         func(r *Requirement) { r.Scope = "build" },
		"location":      func(r *Requirement) { r.Location = Location{Path: "../x"} },
		"registry name": func(r *Requirement) { r.Name, r.Source = "", "x" },
		"credentials": func(r *Requirement) {
			r.Kind, r.Source = RequirementVCS, "git+https://user:token@example.invalid/r.git"
		},
	} {
		r := ok
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: invalid requirement accepted: %+v", name, r)
		}
	}
	at := Requirement{Ecosystem: EcosystemPyPI, Name: "a", Kind: RequirementVCS, Source: "git+https://example.invalid/r.git@v1", Location: Location{Path: "r.txt"}}
	if err := at.Validate(); err != nil {
		t.Errorf("revision after the path rejected as credentials: %v", err)
	}
}
