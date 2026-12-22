package rewrap

import "context"

// CertTypeOrgIntermediateCA is the certificate cert_type sealed with the
// organization master key. Active organization intermediate CAs, pending
// organization CA CSRs, and environment CAs are all stored with this type.
const CertTypeOrgIntermediateCA = "org_intermediate_ca"

// CertTypeMember is a managed member certificate. Its private key is sealed
// with member-key associated data when the envelope exists.
const CertTypeMember = "member"

// OrgKeySealedCertTypes returns the cert_type allowlist. Rewrap lists and
// updates only these types.
func OrgKeySealedCertTypes() []string {
	return []string{CertTypeOrgIntermediateCA, CertTypeMember}
}

// KeyVersionRow is one key_versions ciphertext. It is sealed with AAD dek:<org_id>.
type KeyVersionRow struct {
	ID           string
	OrgID        string
	EncryptedKey []byte
}

// CertificateRow is one allowlisted certificate ciphertext.
// Organization CA rows use AAD org-ca-key:<org_id>:<serial_number>.
// Member-key envelopes use AAD member-key:<org_id>:<serial_number>.
type CertificateRow struct {
	ID                  string
	OrgID               string
	SerialNumber        string
	CertType            string
	EncryptedPrivateKey []byte
}

// OrgWrapKeyRow is one org_wrap_keys ciphertext, sealed with
// AAD wrap-key:<org_id>:<suite hex>.
type OrgWrapKeyRow struct {
	OrgID               string
	Suite               uint16
	EncryptedPrivateKey []byte
}

// BootstrapGrantRow is one org_bootstrap_grants session token, sealed with
// AAD bootstrap-session:<org_id>.
type BootstrapGrantRow struct {
	OrgID        string
	SessionToken []byte
}

// Store is the database surface used by a root-key rewrap.
type Store interface {
	// HasActiveRootEscrow reports whether an active escrow set exists for the
	// root key. Implementations must not read share bytes.
	HasActiveRootEscrow(ctx context.Context) (bool, error)
	// Begin starts one transaction. When readOnly is set the transaction is
	// read-only and row locks are not taken.
	Begin(ctx context.Context, readOnly bool) (Tx, error)
}

// Tx is one rewrap transaction. Updates stay uncommitted until Commit.
type Tx interface {
	// LockOrgWrapKeys takes SHARE ROW EXCLUSIVE on org_wrap_keys so a writing
	// rewrap cannot miss an insert from minikms-backfill. Dry-run must not call it.
	LockOrgWrapKeys(ctx context.Context) error
	ListKeyVersions(ctx context.Context) ([]KeyVersionRow, error)
	ListCertificates(ctx context.Context, certTypes []string) ([]CertificateRow, error)
	UpdateKeyVersion(ctx context.Context, id string, encryptedKey []byte) error
	UpdateCertificate(ctx context.Context, id string, encryptedPrivateKey []byte) error
	ReadKeyVersion(ctx context.Context, id string) ([]byte, error)
	ReadCertificate(ctx context.Context, id string) ([]byte, error)
	ListOrgWrapKeys(ctx context.Context) ([]OrgWrapKeyRow, error)
	UpdateOrgWrapKey(ctx context.Context, orgID string, encryptedPrivateKey []byte) error
	ReadOrgWrapKey(ctx context.Context, orgID string) ([]byte, error)
	ListBootstrapGrants(ctx context.Context) ([]BootstrapGrantRow, error)
	UpdateBootstrapGrant(ctx context.Context, orgID string, sessionToken []byte) error
	ReadBootstrapGrant(ctx context.Context, orgID string) ([]byte, error)
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}
