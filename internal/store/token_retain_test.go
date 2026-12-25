package store

import (
	"testing"
)

func TestKeepNewestJTIs_DoesNotKeepRevokedKeepJTI(t *testing.T) {
	// A was revoked by later issuances, so it is absent from the live set.
	// Keeping A unconditionally would revoke B and return a dead token.
	keepers := KeepNewestJTIs([]string{"C", "B"}, "A", 2)
	if _, ok := keepers["A"]; ok {
		t.Fatal("revoked keepJTI occupied a retention slot")
	}
	if _, ok := keepers["B"]; !ok {
		t.Fatal("newer live token B was not kept")
	}
	if _, ok := keepers["C"]; !ok {
		t.Fatal("newer live token C was not kept")
	}
}

func TestKeepNewestJTIs_KeepsLiveKeepJTI(t *testing.T) {
	keepers := KeepNewestJTIs([]string{"C", "B", "A"}, "C", 2)
	if _, ok := keepers["C"]; !ok {
		t.Fatal("live keepJTI was not kept")
	}
	if _, ok := keepers["B"]; !ok {
		t.Fatal("next newest live token was not kept")
	}
	if _, ok := keepers["A"]; ok {
		t.Fatal("oldest live token was not revoked")
	}
}

func TestUniqueSortedHashes(t *testing.T) {
	got := uniqueSortedHashes("b", []string{"", "a", "b", "c", "a"})
	want := []string{"a", "b", "c"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
