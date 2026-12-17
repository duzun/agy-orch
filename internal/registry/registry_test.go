package registry

import (
	"testing"
)

func TestCoreRegistryBehavior(t *testing.T) {
	// Core registry behavioral tests
	reg := NewRegistry()
	if reg == nil {
		t.Fatalf("NewRegistry returned nil")
	}

	// Register/Get/Has basic
	id := "testID"
	obj := struct{}{}

	ok := reg.Register(id, obj)
	if !ok {
		t.Errorf("Register should succeed on new id")
	}

	if !reg.Has(id) {
		t.Errorf("Has should report registered id true")
	}

	got := reg.Get(id)
	if got != obj {
		t.Errorf("Get should retrieve registered obj")
	}

	// Double Register should fail
	if reg.Register(id, obj) {
		t.Errorf("Double Register should fail")
	}

	// Remove
	if !reg.Remove(id) {
		t.Errorf("Remove should succeed")
	}

	if reg.Has(id) {
		t.Errorf("Removed id should not exist")
	}
}

func TestRegistryEdgeCases(t *testing.T) {
	// Edge-case: empty id and nil object
	reg := NewRegistry()
	if reg.Register("", nil) {
		t.Errorf("Register empty id/nil obj should fail")
	}

	// Remove non-existent
	if reg.Remove("nonexistent") {
		t.Errorf("Remove nonexistent should fail")
	}

	// Get non-existent
	if reg.Get("nope") != nil {
		t.Errorf("Get nonexistent id should return nil")
	}
}
