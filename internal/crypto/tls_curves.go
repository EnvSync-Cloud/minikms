package crypto

import "crypto/tls"

// ClassicalCurvePreferences is the gRPC TLS key-exchange allow-list required
// by cut AC-1. A nonempty list replaces the Go 1.26 default groups, so hybrid
// TLS (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) is not offered.
// Hybrid TLS is out of scope. Weak classical groups such as P-224 are omitted.
func ClassicalCurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	}
}
