package crypto

import (
	"crypto/tls"
	"slices"
	"testing"
)

func TestClassicalCurvePreferences(t *testing.T) {
	got := ClassicalCurvePreferences()
	want := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	if !slices.Equal(got, want) {
		t.Fatalf("CurvePreferences = %v, want %v", got, want)
	}
	for _, hybrid := range []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
	} {
		if slices.Contains(got, hybrid) {
			t.Fatalf("allow-list contains hybrid group %v", hybrid)
		}
	}
	const curveP224 tls.CurveID = 22 // secp224r1
	if slices.Contains(got, curveP224) {
		t.Fatal("allow-list contains weak curve P-224")
	}
}
