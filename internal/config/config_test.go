package config

import (
	"os"
	"testing"
)

func TestLoad_Defaults(t *testing.T) {
	// Set only required env vars
	t.Setenv("MINIKMS_DB_URL", "postgres://localhost/test")
	t.Setenv("MINIKMS_REDIS_URL", "redis://localhost:6379/0")
	t.Setenv("MINIKMS_ROOT_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	t.Setenv("MINIKMS_SESSION_SIGNING_KEY", "test-key")
	t.Setenv("MINIKMS_SESSION_SIGNING_KEY_FILE", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.GRPCAddr != "0.0.0.0:50051" {
		t.Errorf("GRPCAddr = %q, want %q", cfg.GRPCAddr, "0.0.0.0:50051")
	}
	if cfg.DBUrl != "postgres://localhost/test" {
		t.Errorf("DBUrl = %q, want %q", cfg.DBUrl, "postgres://localhost/test")
	}
	if cfg.RedisURL != "redis://localhost:6379/0" {
		t.Errorf("RedisURL = %q, want %q", cfg.RedisURL, "redis://localhost:6379/0")
	}
	if cfg.TLSEnabled {
		t.Errorf("TLSEnabled = true, want false")
	}
	if cfg.AllowInsecure {
		t.Error("AllowInsecure = true, want false")
	}
	if cfg.ReflectionEnabled {
		t.Error("ReflectionEnabled = true, want false")
	}
	if cfg.MayServePlaintext() {
		t.Fatal("startup without TLS and without AllowInsecure must not serve plaintext")
	}
	if cfg.RateLimitPerSecond != 100 {
		t.Errorf("RateLimitPerSecond = %d, want 100", cfg.RateLimitPerSecond)
	}
	if cfg.RateLimitBurst != 200 {
		t.Errorf("RateLimitBurst = %d, want 200", cfg.RateLimitBurst)
	}
	if cfg.MaxEncryptionsPerKey != 1073741824 {
		t.Errorf("MaxEncryptionsPerKey = %d, want 1073741824", cfg.MaxEncryptionsPerKey)
	}
	if cfg.HKDFSalt != "envsync-minikms-v1" {
		t.Errorf("HKDFSalt = %q, want %q", cfg.HKDFSalt, "envsync-minikms-v1")
	}
	if cfg.ShamirTotalShares != 5 {
		t.Errorf("ShamirTotalShares = %d, want 5", cfg.ShamirTotalShares)
	}
	if cfg.ShamirThreshold != 3 {
		t.Errorf("ShamirThreshold = %d, want 3", cfg.ShamirThreshold)
	}
	if cfg.EscrowEnabled {
		t.Error("EscrowEnabled = true, want false")
	}
	if cfg.EscrowCustodians != "custodian-1,custodian-2,custodian-3,custodian-4,custodian-5" {
		t.Errorf("EscrowCustodians = %q", cfg.EscrowCustodians)
	}
	if cfg.HybridKEMMode != "off" {
		t.Errorf("HybridKEMMode = %q, want off", cfg.HybridKEMMode)
	}
	if cfg.HybridWritesEnabled() {
		t.Error("hybrid writes enabled by default")
	}
	if err := cfg.ValidateHybridKEM(); err != nil {
		t.Errorf("ValidateHybridKEM() = %v", err)
	}
	if cfg.DPoPMode != "off" {
		t.Errorf("DPoPMode = %q, want off", cfg.DPoPMode)
	}
	if cfg.DPoPMaxProofAgeSec != 60 {
		t.Errorf("DPoPMaxProofAgeSec = %d, want 60", cfg.DPoPMaxProofAgeSec)
	}
	if cfg.DPoPMaxCallsPerProof != 16 {
		t.Errorf("DPoPMaxCallsPerProof = %d, want 16", cfg.DPoPMaxCallsPerProof)
	}
	if err := cfg.ValidateDPoP(); err != nil {
		t.Errorf("ValidateDPoP() = %v", err)
	}
}

func TestLoad_CustomValues(t *testing.T) {
	t.Setenv("MINIKMS_DB_URL", "postgres://custom/db")
	t.Setenv("MINIKMS_REDIS_URL", "redis://custom:6380/1")
	t.Setenv("MINIKMS_ROOT_KEY", "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
	t.Setenv("MINIKMS_SESSION_SIGNING_KEY", "")
	t.Setenv("MINIKMS_SESSION_SIGNING_KEY_FILE", "/run/secrets/session-key.pem")
	t.Setenv("MINIKMS_GRPC_ADDR", "127.0.0.1:9090")
	t.Setenv("MINIKMS_TLS_ENABLED", "true")
	t.Setenv("MINIKMS_ALLOW_INSECURE", "true")
	t.Setenv("MINIKMS_REFLECTION_ENABLED", "true")
	t.Setenv("MINIKMS_TLS_CERT", "/path/to/cert.pem")
	t.Setenv("MINIKMS_TLS_KEY", "/path/to/key.pem")
	t.Setenv("MINIKMS_TLS_CA_FILE", "/path/to/ca.pem")
	t.Setenv("MINIKMS_RATE_LIMIT_PER_SECOND", "50")
	t.Setenv("MINIKMS_RATE_LIMIT_BURST", "100")
	t.Setenv("MINIKMS_MAX_ENCRYPTIONS_PER_KEY", "500000")
	t.Setenv("MINIKMS_HKDF_SALT", "custom-salt")
	t.Setenv("MINIKMS_SHAMIR_TOTAL_SHARES", "7")
	t.Setenv("MINIKMS_SHAMIR_THRESHOLD", "4")
	t.Setenv("MINIKMS_ESCROW_ENABLED", "true")
	t.Setenv("MINIKMS_ESCROW_SEAL_KEY_FILE", "/run/secrets/escrow-seal-key")
	t.Setenv("MINIKMS_ESCROW_CUSTODIANS", "alice,bob,carol,dave,erin,frank,grace")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.GRPCAddr != "127.0.0.1:9090" {
		t.Errorf("GRPCAddr = %q, want %q", cfg.GRPCAddr, "127.0.0.1:9090")
	}
	if !cfg.TLSEnabled {
		t.Errorf("TLSEnabled = false, want true")
	}
	if !cfg.AllowInsecure {
		t.Error("AllowInsecure = false, want true")
	}
	if !cfg.ReflectionEnabled {
		t.Error("ReflectionEnabled = false, want true")
	}
	if cfg.MayServePlaintext() {
		t.Error("TLS-enabled config must not report plaintext serving")
	}
	if cfg.TLSCert != "/path/to/cert.pem" {
		t.Errorf("TLSCert = %q, want %q", cfg.TLSCert, "/path/to/cert.pem")
	}
	if cfg.TLSKey != "/path/to/key.pem" {
		t.Errorf("TLSKey = %q, want %q", cfg.TLSKey, "/path/to/key.pem")
	}
	if cfg.TLSCAFile != "/path/to/ca.pem" {
		t.Errorf("TLSCAFile = %q, want %q", cfg.TLSCAFile, "/path/to/ca.pem")
	}
	if cfg.RateLimitPerSecond != 50 {
		t.Errorf("RateLimitPerSecond = %d, want 50", cfg.RateLimitPerSecond)
	}
	if cfg.MaxEncryptionsPerKey != 500000 {
		t.Errorf("MaxEncryptionsPerKey = %d, want 500000", cfg.MaxEncryptionsPerKey)
	}
	if cfg.HKDFSalt != "custom-salt" {
		t.Errorf("HKDFSalt = %q, want %q", cfg.HKDFSalt, "custom-salt")
	}
	if cfg.SessionSigningKeyFile != "/run/secrets/session-key.pem" {
		t.Errorf("SessionSigningKeyFile = %q", cfg.SessionSigningKeyFile)
	}
	if cfg.ShamirTotalShares != 7 {
		t.Errorf("ShamirTotalShares = %d, want 7", cfg.ShamirTotalShares)
	}
	if cfg.ShamirThreshold != 4 {
		t.Errorf("ShamirThreshold = %d, want 4", cfg.ShamirThreshold)
	}
	if !cfg.EscrowEnabled || cfg.EscrowSealKeyFile != "/run/secrets/escrow-seal-key" {
		t.Errorf("unexpected escrow config: enabled=%t file=%q", cfg.EscrowEnabled, cfg.EscrowSealKeyFile)
	}
}

func TestLoad_MissingRequired(t *testing.T) {
	// Clear all MINIKMS_ env vars
	for _, env := range os.Environ() {
		if len(env) > 8 && env[:8] == "MINIKMS_" {
			key := env
			for i, c := range env {
				if c == '=' {
					key = env[:i]
					break
				}
			}
			os.Unsetenv(key)
		}
	}

	_, err := Load()
	if err == nil {
		t.Fatal("Load() should error when required vars are missing")
	}
}

func TestMayServePlaintext(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want bool
	}{
		{name: "startup without TLS and without AllowInsecure", cfg: Config{}, want: false},
		{name: "tls enabled", cfg: Config{TLSEnabled: true}, want: false},
		{name: "explicit insecure opt-in", cfg: Config{AllowInsecure: true}, want: true},
		{name: "tls and insecure opt-in is not plaintext", cfg: Config{TLSEnabled: true, AllowInsecure: true}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.MayServePlaintext(); got != tt.want {
				t.Fatalf("MayServePlaintext() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLoad_AllowInsecurePermitsPlaintext(t *testing.T) {
	t.Setenv("MINIKMS_DB_URL", "postgres://localhost/test")
	t.Setenv("MINIKMS_REDIS_URL", "redis://localhost:6379/0")
	t.Setenv("MINIKMS_TLS_ENABLED", "false")
	t.Setenv("MINIKMS_ALLOW_INSECURE", "true")
	t.Setenv("MINIKMS_REFLECTION_ENABLED", "false")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.TLSEnabled {
		t.Fatal("TLSEnabled = true, want false")
	}
	if !cfg.AllowInsecure {
		t.Fatal("AllowInsecure = false, want true")
	}
	if cfg.ReflectionEnabled {
		t.Fatal("ReflectionEnabled = true, want false")
	}
	if !cfg.MayServePlaintext() {
		t.Fatal("explicit MINIKMS_ALLOW_INSECURE must permit plaintext when TLS is disabled")
	}
}

func TestValidateHybridKEM(t *testing.T) {
	t.Setenv("MINIKMS_DB_URL", "postgres://localhost/test")
	t.Setenv("MINIKMS_REDIS_URL", "redis://localhost:6379/0")
	t.Setenv("MINIKMS_HYBRID_KEM_MODE", "on")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.HybridWritesEnabled() {
		t.Fatal("on must enable hybrid writes")
	}
	if err := cfg.ValidateHybridKEM(); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MINIKMS_HYBRID_KEM_MODE", "hybrid")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ValidateHybridKEM(); err == nil {
		t.Fatal("unknown mode accepted")
	}
}
