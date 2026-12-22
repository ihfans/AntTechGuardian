// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/scannertest"
)

func names(adapters []domain.EcosystemAdapter) []string {
	var out []string
	for _, a := range adapters {
		out = append(out, string(a.Ecosystem())+"/"+a.(*scannertest.Adapter).Name())
	}
	return out
}

func TestRegistryOrderIsDeterministic(t *testing.T) {
	all := []*scannertest.Adapter{
		{AdapterName: "yarn", Eco: domain.EcosystemNPM, Base: "yarn.lock"},
		{AdapterName: "gomod", Eco: domain.EcosystemGo, Base: "go.mod"},
		{AdapterName: "cargo", Eco: domain.EcosystemCratesIO, Base: "Cargo.lock"},
		{AdapterName: "npm", Eco: domain.EcosystemNPM, Base: "package-lock.json"},
		{AdapterName: "pnpm", Eco: domain.EcosystemNPM, Base: "pnpm-lock.yaml"},
	}
	want := []string{"Go/gomod", "crates.io/cargo", "npm/npm", "npm/pnpm", "npm/yarn"}
	// Every insertion order yields the same registry order.
	for i := range all {
		perm := append(slices.Clone(all[i:]), all[:i]...)
		slices.Reverse(perm[1:])
		r := &scanner.Registry{}
		for _, a := range perm {
			if err := r.Register(a); err != nil {
				t.Fatal(err)
			}
		}
		if got := names(r.Adapters()); !slices.Equal(got, want) {
			t.Errorf("order %d: got %v, want %v", i, got, want)
		}
	}
}

func TestRegistryMatchFirstInOrder(t *testing.T) {
	always := func(string) bool { return true }
	r, err := scanner.NewRegistry(
		&scannertest.Adapter{AdapterName: "b", HandlesFunc: always},
		&scannertest.Adapter{AdapterName: "a", HandlesFunc: always},
	)
	if err != nil {
		t.Fatal(err)
	}
	a, err := r.Match("x")
	if err != nil || a.(*scannertest.Adapter).Name() != "a" {
		t.Errorf("Match = %v, %v; want adapter a", a, err)
	}
	none, _ := scanner.NewRegistry(&scannertest.Adapter{AdapterName: "n", Base: "go.mod"})
	if a, err := none.Match("other"); a != nil || err != nil {
		t.Errorf("Match(other) = %v, %v; want nil", a, err)
	}
}

func TestRegistryMatchRecoversPanic(t *testing.T) {
	r, _ := scanner.NewRegistry(&scannertest.Adapter{AdapterName: "p", HandlesFunc: func(string) bool { panic("boom") }})
	a, err := r.Match("x")
	if a == nil || err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("Match = %v, %v; want the adapter and a panic error", a, err)
	}
}

func TestRegistryRejectsInvalid(t *testing.T) {
	r := &scanner.Registry{}
	if err := r.Register(nil); err == nil {
		t.Error("nil adapter accepted")
	}
	a := &scannertest.Adapter{AdapterName: "x", Base: "go.mod"}
	if err := r.Register(a); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(&scannertest.Adapter{AdapterName: "x", Base: "other"}); err == nil {
		t.Error("duplicate adapter accepted")
	}
	if err := r.Register(&scannertest.Adapter{AdapterName: "x", Eco: domain.EcosystemGo}); err != nil {
		t.Errorf("same name in another ecosystem rejected: %v", err)
	}
	if r.Len() != 2 {
		t.Errorf("Len = %d, want 2", r.Len())
	}
	if _, err := scanner.NewRegistry(a, a); err == nil {
		t.Error("NewRegistry accepted a duplicate")
	}
}

func TestRegisterPanicsOnNil(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("Register(nil) did not panic")
		}
	}()
	scanner.Register(nil)
}

func TestDefaultRegistryIsShared(t *testing.T) {
	a, b := scanner.DefaultRegistry(), scanner.DefaultRegistry()
	if a == nil || a != b {
		t.Error("DefaultRegistry does not return one shared registry")
	}
}
