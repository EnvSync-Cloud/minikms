package crypto

import "crypto/tls"

// ClassicalCurvePreferences is the gRPC TLS key-exchange allow-list.
// Hybrid groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)
// are omitted so a Go 1.26+ toolchain does not offer them.
func ClassicalCurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	}
}
