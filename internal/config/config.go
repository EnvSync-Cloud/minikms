package config

import (
	"fmt"
	"path/filepath"

	"github.com/kelseyhightower/envconfig"
)

// Config holds all miniKMS configuration loaded from environment variables.
type Config struct {
	GRPCAddr string `envconfig:"MINIKMS_GRPC_ADDR" default:"0.0.0.0:50051"`
	// UnixSocket is an optional additional listener. Empty keeps TCP only.
	UnixSocket     string `envconfig:"MINIKMS_UNIX_SOCKET"`
	DBUrl          string `envconfig:"MINIKMS_DB_URL" required:"true"`
	RedisURL       string `envconfig:"MINIKMS_REDIS_URL" required:"true"`
	RootKey        string `envconfig:"MINIKMS_ROOT_KEY"`
	RootKeyFile    string `envconfig:"MINIKMS_ROOT_KEY_FILE"`
	RootCACert     string `envconfig:"MINIKMS_ROOT_CA_CERT"`
	RootCACertFile string `envconfig:"MINIKMS_ROOT_CA_CERT_FILE"`
	RootCAKey      string `envconfig:"MINIKMS_ROOT_CA_KEY"`
	RootCAKeyFile  string `envconfig:"MINIKMS_ROOT_CA_KEY_FILE"`

	// Session JWT signing key sources. Source selection and key validation are
	// handled by the auth loader.
	SessionSigningKey     string `envconfig:"MINIKMS_SESSION_SIGNING_KEY"`
	SessionSigningKeyFile string `envconfig:"MINIKMS_SESSION_SIGNING_KEY_FILE"`

	TLSEnabled bool `envconfig:"MINIKMS_TLS_ENABLED" default:"false"`
	// AllowInsecure permits a plaintext listener for local development only.
	AllowInsecure bool `envconfig:"MINIKMS_ALLOW_INSECURE" default:"false"`
	// ReflectionEnabled registers gRPC server reflection when explicitly set.
	ReflectionEnabled bool   `envconfig:"MINIKMS_REFLECTION_ENABLED" default:"false"`
	TLSCert           string `envconfig:"MINIKMS_TLS_CERT"`
	TLSKey            string `envconfig:"MINIKMS_TLS_KEY"`
	TLSCAFile         string `envconfig:"MINIKMS_TLS_CA_FILE"`

	// Rate limiting. PerSecond is the sustained refill. Burst is the bucket
	// capacity. A cold bucket starts full, so a quiet caller may use Burst
	// immediately and then continues at PerSecond.
	// Defaults stay 100/s and burst 200. A co-located API that still fans out
	// one RPC per key can exhaust that burst; raise the two values, or call
	// Vault.BatchRead. BatchAccounting applies only to Vault.BatchRead:
	// "rpc" (default) spends one token per RPC, "keys" spends one token per key
	// (capped at 200). In keys mode the burst must cover the batch size.
	RateLimitPerSecond       int    `envconfig:"MINIKMS_RATE_LIMIT_PER_SECOND" default:"100"`
	RateLimitBurst           int    `envconfig:"MINIKMS_RATE_LIMIT_BURST" default:"200"`
	RateLimitBatchAccounting string `envconfig:"MINIKMS_RATE_LIMIT_BATCH_ACCOUNTING" default:"rpc"`

	// Postgres pool. Max 20 and min 5 match the previous hardcoded pool.
	// Statement and idle-in-transaction timeouts are milliseconds. 0 disables
	// that timeout. A value already set on MINIKMS_DB_URL is left as-is.
	DBPoolMax            int `envconfig:"MINIKMS_DB_POOL_MAX" default:"20"`
	DBPoolMin            int `envconfig:"MINIKMS_DB_POOL_MIN" default:"5"`
	DBStatementTimeoutMS int `envconfig:"MINIKMS_DB_STATEMENT_TIMEOUT_MS" default:"30000"`
	DBIdleInTxTimeoutMS  int `envconfig:"MINIKMS_DB_IDLE_IN_TX_TIMEOUT_MS" default:"60000"`

	// Key rotation
	MaxEncryptionsPerKey int64 `envconfig:"MINIKMS_MAX_ENCRYPTIONS_PER_KEY" default:"1073741824"` // 2^30

	// HKDF salt for key derivation (override to make miniKMS instance-specific)
	HKDFSalt string `envconfig:"MINIKMS_HKDF_SALT" default:"envsync-minikms-v1"`

	// Shamir defaults
	ShamirTotalShares int `envconfig:"MINIKMS_SHAMIR_TOTAL_SHARES" default:"5"`
	ShamirThreshold   int `envconfig:"MINIKMS_SHAMIR_THRESHOLD" default:"3"`

	// Escrow is opt-in because its seal key must come from an independent HSM or
	// secret-manager entry, never from the root key being protected.
	EscrowEnabled     bool   `envconfig:"MINIKMS_ESCROW_ENABLED" default:"false"`
	EscrowSealKey     string `envconfig:"MINIKMS_ESCROW_SEAL_KEY"`
	EscrowSealKeyFile string `envconfig:"MINIKMS_ESCROW_SEAL_KEY_FILE"`
	EscrowCustodians  string `envconfig:"MINIKMS_ESCROW_CUSTODIANS" default:"custodian-1,custodian-2,custodian-3,custodian-4,custodian-5"`

	// HybridKEMMode controls vault layer-2 and member-wrap writers.
	// off (default) keeps P-384 ECIES writes. on writes MKHW / X-Wing.
	HybridKEMMode string `envconfig:"MINIKMS_HYBRID_KEM_MODE" default:"off"`

	// Forwarded-proof check. off is the standalone default. monitor and enforce
	// require the issuer, JWKS, audience, and allowed htu origins.
	DPoPMode              string `envconfig:"MINIKMS_DPOP_MODE" default:"off"`
	DPoPIssuer            string `envconfig:"MINIKMS_DPOP_ISSUER"`
	DPoPJWKSURL           string `envconfig:"MINIKMS_DPOP_JWKS_URL"`
	DPoPAudience          string `envconfig:"MINIKMS_DPOP_AUDIENCE"`
	DPoPAllowedHTUOrigins string `envconfig:"MINIKMS_DPOP_ALLOWED_HTU_ORIGINS"`
	DPoPMaxProofAgeSec    int    `envconfig:"MINIKMS_DPOP_MAX_PROOF_AGE_SEC" default:"60"`
	DPoPMaxCallsPerProof  int    `envconfig:"MINIKMS_DPOP_MAX_CALLS_PER_PROOF" default:"16"`
}

// Load reads config from environment variables.
func Load() (*Config, error) {
	var cfg Config
	if err := envconfig.Process("", &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// MayServePlaintext reports whether the process may listen without TLS.
// Plaintext is allowed only when AllowInsecure is set and TLS is disabled.
// Startup without TLS and without AllowInsecure fails this check.
func (c Config) MayServePlaintext() bool {
	return !c.TLSEnabled && c.AllowInsecure
}

// ValidateDPoP rejects a monitor or enforce floor that cannot verify tokens.
func (c Config) ValidateDPoP() error {
	switch c.DPoPMode {
	case "", "off":
		return nil
	case "monitor", "enforce":
		if c.DPoPIssuer == "" || c.DPoPJWKSURL == "" || c.DPoPAudience == "" || c.DPoPAllowedHTUOrigins == "" {
			return fmt.Errorf("MINIKMS_DPOP_MODE=%s requires MINIKMS_DPOP_ISSUER, MINIKMS_DPOP_JWKS_URL, MINIKMS_DPOP_AUDIENCE, and MINIKMS_DPOP_ALLOWED_HTU_ORIGINS", c.DPoPMode)
		}
		if c.DPoPMaxProofAgeSec <= 0 || c.DPoPMaxCallsPerProof <= 0 {
			return fmt.Errorf("dpop freshness window and call budget must be positive")
		}
		return nil
	default:
		return fmt.Errorf("MINIKMS_DPOP_MODE must be off, monitor, or enforce")
	}
}

// HybridWritesEnabled reports whether new vault and member wraps use X-Wing.
func (c Config) HybridWritesEnabled() bool {
	return c.HybridKEMMode == "on"
}

// ValidateRateLimit rejects a non-positive bucket or an unknown batch mode.
func (c Config) ValidateRateLimit() error {
	if c.RateLimitPerSecond <= 0 || c.RateLimitBurst <= 0 {
		return fmt.Errorf("MINIKMS_RATE_LIMIT_PER_SECOND and MINIKMS_RATE_LIMIT_BURST must be positive")
	}
	switch c.RateLimitBatchAccounting {
	case "", "rpc", "keys":
		return nil
	default:
		return fmt.Errorf("MINIKMS_RATE_LIMIT_BATCH_ACCOUNTING must be rpc or keys")
	}
}

// ValidatePool rejects a pool that cannot open or a negative timeout.
func (c Config) ValidatePool() error {
	if c.DBPoolMin <= 0 || c.DBPoolMax <= 0 || c.DBPoolMin > c.DBPoolMax || c.DBPoolMax > 1024 {
		return fmt.Errorf("MINIKMS_DB_POOL_MIN and MINIKMS_DB_POOL_MAX must be positive, min <= max, and max <= 1024")
	}
	if c.DBStatementTimeoutMS < 0 || c.DBStatementTimeoutMS > 3_600_000 {
		return fmt.Errorf("MINIKMS_DB_STATEMENT_TIMEOUT_MS must be between 0 and 3600000")
	}
	if c.DBIdleInTxTimeoutMS < 0 || c.DBIdleInTxTimeoutMS > 3_600_000 {
		return fmt.Errorf("MINIKMS_DB_IDLE_IN_TX_TIMEOUT_MS must be between 0 and 3600000")
	}
	return nil
}

// ValidateUnixSocket allows an empty path. A set path must be absolute.
func (c Config) ValidateUnixSocket() error {
	if c.UnixSocket == "" {
		return nil
	}
	if !filepath.IsAbs(c.UnixSocket) {
		return fmt.Errorf("MINIKMS_UNIX_SOCKET must be an absolute path")
	}
	return nil
}

// ValidateHybridKEM rejects an unknown MINIKMS_HYBRID_KEM_MODE value.
func (c Config) ValidateHybridKEM() error {
	switch c.HybridKEMMode {
	case "", "off", "on":
		return nil
	default:
		return fmt.Errorf("MINIKMS_HYBRID_KEM_MODE must be off or on")
	}
}
