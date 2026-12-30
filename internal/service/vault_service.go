package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/envsync-cloud/minikms/internal/audit"
	"github.com/envsync-cloud/minikms/internal/crypto"
	"github.com/envsync-cloud/minikms/internal/keys"
	"github.com/envsync-cloud/minikms/internal/pkistore"
	"github.com/envsync-cloud/minikms/internal/store"
)

// VaultStore abstracts the database operations needed by VaultService.
type VaultStore interface {
	// PKI cert lookups
	GetOrgCA(ctx context.Context, orgID, envID string) (*pkistore.CertRecord, error)
	GetCertificateBySerialWithKey(ctx context.Context, serialNumber string) (*pkistore.CertRecord, error)

	// Org CA wrap lookups
	GetOrgCAWrap(ctx context.Context, orgID, memberID string) (*keys.OrgCAWrapRecord, error)

	// Vault entry CRUD
	WriteVaultEntry(ctx context.Context, entry *store.VaultEntry) error
	GetLatestVaultEntry(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string) (*store.VaultEntry, error)
	// GetLatestVaultEntriesByKeys returns the latest live row for each requested
	// key in one query. Keys with no live row are omitted. Every returned row
	// must match orgID, scopeID, entryType, and envTypeID.
	GetLatestVaultEntriesByKeys(ctx context.Context, orgID, scopeID, entryType string, envTypeID *string, keys []string) ([]*store.VaultEntry, error)
	GetVaultEntryVersion(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string, version int) (*store.VaultEntry, error)
	GetNextVaultVersion(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string) (int, error)
	SoftDeleteVaultEntry(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string) error
	DestroyVaultEntry(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string, version int) (int, error)
	ListVaultEntries(ctx context.Context, orgID, scopeID, entryType string, envTypeID *string) ([]store.VaultListItem, error)
	GetVaultEntryHistory(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string) ([]*store.VaultEntry, error)
	ListLatestVaultEntries(ctx context.Context) ([]*store.VaultEntry, error)
}

// VaultService provides zero-trust secret storage, replacing HashiCorp Vault KV v2.
// It implements the 3-layer encryption pipeline:
//
//	Layer 1: RSA/Hybrid (BYOK) — happens in envsync-api (value arrives pre-encrypted)
//	Layer 2: ECIES with Org CA — happens here on write/read
//	Layer 3: KMS envelope encryption — happens here on write/read
type VaultService struct {
	dekManager     *keys.AppDEKManager
	orgKeyMgr      *keys.OrgKeyManager
	orgCAWrapMgr   *keys.OrgCAWrapManager
	wrapKeys       *keys.OrgWrapKeyManager
	hybridWrites   bool
	vaultStore     VaultStore
	auditLogger    *audit.AuditLogger
	sessionService *SessionService
}

// NewVaultService creates a new VaultService.
func NewVaultService(
	dekManager *keys.AppDEKManager,
	orgCAWrapMgr *keys.OrgCAWrapManager,
	vaultStore VaultStore,
	auditLogger *audit.AuditLogger,
	sessionService *SessionService,
) *VaultService {
	return &VaultService{
		dekManager:     dekManager,
		orgCAWrapMgr:   orgCAWrapMgr,
		vaultStore:     vaultStore,
		auditLogger:    auditLogger,
		sessionService: sessionService,
	}
}

// SetOrgKeyManager supplies the organization key used to open managed member key envelopes.
func (v *VaultService) SetOrgKeyManager(mgr *keys.OrgKeyManager) {
	if v != nil {
		v.orgKeyMgr = mgr
	}
}

// SetWrapKeyManager supplies the per-org X-Wing wrap-key store used to open MKHW blobs.
func (v *VaultService) SetWrapKeyManager(mgr *keys.OrgWrapKeyManager) {
	if v != nil {
		v.wrapKeys = mgr
	}
}

// SetHybridWrites enables MKHW layer-2 writes. Reads of MKHW still work when this is off.
func (v *VaultService) SetHybridWrites(on bool) {
	if v != nil {
		v.hybridWrites = on
	}
}

// VaultWriteRequest represents a request to write a vault entry.
type VaultWriteRequest struct {
	OrgID     string
	ScopeID   string
	EntryType string
	Key       string
	EnvTypeID *string
	Value     []byte // Layer 1 output (RSA/Hybrid encrypted blob from envsync-api)
	CreatedBy string // member_id
}

// VaultWriteResponse represents the result of a vault write.
type VaultWriteResponse struct {
	ID           string
	Version      int
	KeyVersionID string
}

// Write stores an encrypted value in the vault.
// Encryption pipeline: receives Layer 1 output → applies Layer 2 (ECIES) → applies Layer 3 (KMS envelope).
func (v *VaultService) Write(ctx context.Context, sessionToken string, req *VaultWriteRequest) (*VaultWriteResponse, error) {
	if req == nil {
		return nil, invalidArgument("request is required")
	}
	if err := validateVaultFields(req.OrgID, req.ScopeID, req.EntryType, req.Key, true); err != nil {
		return nil, err
	}

	// Validate session
	_, err := v.authorize(ctx, sessionToken, req.OrgID, "vault:write")
	if err != nil {
		return nil, err
	}

	layer2, err := v.encryptLayer2(ctx, req.OrgID, req.Value)
	if err != nil {
		return nil, err
	}

	// Layer 3: KMS envelope encryption
	dek, keyVersionID, err := v.dekManager.GetOrCreateDEK(ctx, req.OrgID, req.ScopeID)
	if err != nil {
		return nil, internalError("failed to get DEK", err)
	}
	defer zeroize(dek)

	aad := fmt.Sprintf("%s:%s:%s:%s", req.EntryType, req.OrgID, req.ScopeID, req.Key)
	if req.EnvTypeID != nil {
		aad = fmt.Sprintf("%s:%s:%s:%s:%s", req.EntryType, req.OrgID, req.ScopeID, *req.EnvTypeID, req.Key)
	}

	kmsCiphertext, err := crypto.Encrypt(dek, layer2, []byte(aad))
	if err != nil {
		return nil, internalError("KMS encryption failed", err)
	}

	// Get next version
	version, err := v.vaultStore.GetNextVaultVersion(ctx, req.OrgID, req.ScopeID, req.EntryType, req.Key, req.EnvTypeID)
	if err != nil {
		return nil, internalError("failed to get next vault version", err)
	}

	// Store
	entry := &store.VaultEntry{
		OrgID:          req.OrgID,
		ScopeID:        req.ScopeID,
		EntryType:      req.EntryType,
		Key:            req.Key,
		EnvTypeID:      req.EnvTypeID,
		EncryptedValue: kmsCiphertext,
		KeyVersionID:   keyVersionID,
		Version:        version,
		CreatedBy:      &req.CreatedBy,
	}

	if err := v.vaultStore.WriteVaultEntry(ctx, entry); err != nil {
		return nil, internalError("failed to write vault entry", err)
	}

	_ = v.auditLogger.Log(ctx, req.OrgID, "vault_write", req.CreatedBy,
		fmt.Sprintf("Wrote %s/%s/%s v%d", req.ScopeID, req.EntryType, req.Key, entry.Version), "")

	return &VaultWriteResponse{
		ID:           entry.ID,
		Version:      entry.Version,
		KeyVersionID: keyVersionID,
	}, nil
}

// VaultReadRequest represents a request to read a vault entry.
type VaultReadRequest struct {
	OrgID             string
	ScopeID           string
	EntryType         string
	Key               string
	EnvTypeID         *string
	ClientSideDecrypt bool // true for BYOK, false for managed
}

// VaultReadResponse represents the result of a vault read.
type VaultReadResponse struct {
	ID             string
	OrgID          string
	ScopeID        string
	EntryType      string
	Key            string
	EnvTypeID      *string
	EncryptedValue []byte // Content depends on ClientSideDecrypt flag
	KeyVersionID   string
	Version        int
	CreatedAt      time.Time
	CreatedBy      *string

	// For BYOK client-side decrypt
	MemberWrapEphemeralPub []byte
	MemberWrappedOrgCAKey  []byte
}

// Read retrieves and partially decrypts a vault entry.
// For BYOK: returns KMS-unwrapped ECIES blob + member wrap data for client-side decryption.
// For managed: performs full server-side ECIES unwrap, returns Layer 1 output.
func (v *VaultService) Read(ctx context.Context, sessionToken string, req *VaultReadRequest) (*VaultReadResponse, error) {
	if req == nil {
		return nil, invalidArgument("request is required")
	}
	if err := validateVaultFields(req.OrgID, req.ScopeID, req.EntryType, req.Key, true); err != nil {
		return nil, err
	}

	// Validate session
	session, err := v.authorize(ctx, sessionToken, req.OrgID, "vault:read")
	if err != nil {
		return nil, err
	}

	// Fetch entry
	entry, err := v.vaultStore.GetLatestVaultEntry(ctx, req.OrgID, req.ScopeID, req.EntryType, req.Key, req.EnvTypeID)
	if err != nil {
		return nil, internalError("failed to read vault entry", err)
	}
	if entry == nil {
		return nil, NewDomainError(ErrorNotFound, "vault entry not found", nil)
	}

	return v.decryptEntry(ctx, session, entry, req.ClientSideDecrypt, nil, true)
}

// VaultReadVersionRequest represents a request to read a specific version.
type VaultReadVersionRequest struct {
	OrgID             string
	ScopeID           string
	EntryType         string
	Key               string
	EnvTypeID         *string
	Version           int
	ClientSideDecrypt bool
}

// ReadVersion retrieves a specific version of a vault entry.
func (v *VaultService) ReadVersion(ctx context.Context, sessionToken string, req *VaultReadVersionRequest) (*VaultReadResponse, error) {
	if req == nil {
		return nil, invalidArgument("request is required")
	}
	if err := validateVaultFields(req.OrgID, req.ScopeID, req.EntryType, req.Key, true); err != nil {
		return nil, err
	}
	if req.Version <= 0 {
		return nil, invalidArgument("version must be greater than zero")
	}

	// Validate session
	session, err := v.authorize(ctx, sessionToken, req.OrgID, "vault:read")
	if err != nil {
		return nil, err
	}

	// Fetch specific version
	entry, err := v.vaultStore.GetVaultEntryVersion(ctx, req.OrgID, req.ScopeID, req.EntryType, req.Key, req.EnvTypeID, req.Version)
	if err != nil {
		return nil, internalError("failed to read vault entry version", err)
	}
	if entry == nil {
		return nil, NewDomainError(ErrorNotFound, "vault entry version not found", nil)
	}

	return v.decryptEntry(ctx, session, entry, req.ClientSideDecrypt, nil, true)
}

// VaultDeleteRequest represents a soft delete request.
type VaultDeleteRequest struct {
	OrgID     string
	ScopeID   string
	EntryType string
	Key       string
	EnvTypeID *string
}

// Delete performs a soft delete (marks as deleted, recoverable).
func (v *VaultService) Delete(ctx context.Context, sessionToken string, req *VaultDeleteRequest) error {
	if req == nil {
		return invalidArgument("request is required")
	}
	if err := validateVaultFields(req.OrgID, req.ScopeID, req.EntryType, req.Key, true); err != nil {
		return err
	}

	// Validate session
	session, err := v.authorize(ctx, sessionToken, req.OrgID, "vault:delete")
	if err != nil {
		return err
	}

	if err := v.vaultStore.SoftDeleteVaultEntry(ctx, req.OrgID, req.ScopeID, req.EntryType, req.Key, req.EnvTypeID); err != nil {
		return internalError("failed to delete vault entry", err)
	}

	_ = v.auditLogger.Log(ctx, req.OrgID, "vault_delete", session.MemberID,
		fmt.Sprintf("Soft-deleted %s/%s/%s", req.ScopeID, req.EntryType, req.Key), "")

	return nil
}

// VaultDestroyRequest represents a permanent delete request.
type VaultDestroyRequest struct {
	OrgID     string
	ScopeID   string
	EntryType string
	Key       string
	EnvTypeID *string
	Version   int // 0 = destroy all versions
}

// Destroy permanently deletes a vault entry (irrecoverable).
func (v *VaultService) Destroy(ctx context.Context, sessionToken string, req *VaultDestroyRequest) (int, error) {
	if req == nil {
		return 0, invalidArgument("request is required")
	}
	if err := validateVaultFields(req.OrgID, req.ScopeID, req.EntryType, req.Key, true); err != nil {
		return 0, err
	}
	if req.Version < 0 {
		return 0, invalidArgument("version must not be negative")
	}

	// Validate session — require admin role for destroy
	session, err := v.authorize(ctx, sessionToken, req.OrgID, "vault:delete")
	if err != nil {
		return 0, err
	}
	if session.Role != "admin" && session.Role != "master" {
		return 0, NewDomainError(ErrorPermissionDenied, "admin role required", nil)
	}

	count, err := v.vaultStore.DestroyVaultEntry(ctx, req.OrgID, req.ScopeID, req.EntryType, req.Key, req.EnvTypeID, req.Version)
	if err != nil {
		return 0, internalError("failed to destroy vault entry", err)
	}

	_ = v.auditLogger.Log(ctx, req.OrgID, "vault_destroy", session.MemberID,
		fmt.Sprintf("Destroyed %s/%s/%s (count: %d)", req.ScopeID, req.EntryType, req.Key, count), "")

	return count, nil
}

// VaultListRequest represents a list request.
type VaultListRequest struct {
	OrgID     string
	ScopeID   string
	EntryType string
	EnvTypeID *string
}

// VaultListResponse holds the list result.
type VaultListResponse struct {
	Entries []store.VaultListItem
}

// List returns all active keys within a scope.
func (v *VaultService) List(ctx context.Context, sessionToken string, req *VaultListRequest) (*VaultListResponse, error) {
	if req == nil {
		return nil, invalidArgument("request is required")
	}
	if err := validateVaultFields(req.OrgID, req.ScopeID, req.EntryType, "", false); err != nil {
		return nil, err
	}

	// Validate session
	if _, err := v.authorize(ctx, sessionToken, req.OrgID, "vault:read"); err != nil {
		return nil, err
	}

	entries, err := v.vaultStore.ListVaultEntries(ctx, req.OrgID, req.ScopeID, req.EntryType, req.EnvTypeID)
	if err != nil {
		return nil, internalError("failed to list vault entries", err)
	}

	return &VaultListResponse{Entries: entries}, nil
}

// VaultHistoryRequest represents a history request.
type VaultHistoryRequest struct {
	OrgID     string
	ScopeID   string
	EntryType string
	Key       string
	EnvTypeID *string
}

// VaultHistoryResponse holds version history.
type VaultHistoryResponse struct {
	Versions []VaultVersionInfo
}

// VaultVersionInfo describes a single version.
type VaultVersionInfo struct {
	Version      int
	KeyVersionID string
	CreatedAt    time.Time
	CreatedBy    *string
	Deleted      bool
	Destroyed    bool
}

// History returns the version history of a vault entry.
func (v *VaultService) History(ctx context.Context, sessionToken string, req *VaultHistoryRequest) (*VaultHistoryResponse, error) {
	if req == nil {
		return nil, invalidArgument("request is required")
	}
	if err := validateVaultFields(req.OrgID, req.ScopeID, req.EntryType, req.Key, true); err != nil {
		return nil, err
	}

	// Validate session
	if _, err := v.authorize(ctx, sessionToken, req.OrgID, "vault:read"); err != nil {
		return nil, err
	}

	entries, err := v.vaultStore.GetVaultEntryHistory(ctx, req.OrgID, req.ScopeID, req.EntryType, req.Key, req.EnvTypeID)
	if err != nil {
		return nil, internalError("failed to get vault history", err)
	}

	versions := make([]VaultVersionInfo, len(entries))
	for i, e := range entries {
		versions[i] = VaultVersionInfo{
			Version:      e.Version,
			KeyVersionID: e.KeyVersionID,
			CreatedAt:    e.CreatedAt,
			CreatedBy:    e.CreatedBy,
			Deleted:      e.DeletedAt != nil,
			Destroyed:    e.Destroyed,
		}
	}

	return &VaultHistoryResponse{Versions: versions}, nil
}

// --- Internal helpers ---

// getOrgCAPublicKey retrieves the Org CA's public key from the certificates table.
// The public key is always available (stored in the cert) — no session needed for encrypt.
func (v *VaultService) getOrgCAPublicKey(ctx context.Context, orgID string) (*ecdsa.PublicKey, error) {
	certRecord, err := v.vaultStore.GetOrgCA(ctx, orgID, "")
	if err != nil {
		return nil, internalError("failed to get Org CA certificate", err)
	}
	if certRecord == nil {
		return nil, NewDomainError(ErrorFailedPrecondition, "organization PKI is not initialized", nil)
	}

	block, _ := pem.Decode([]byte(certRecord.CertPEM))
	if block == nil {
		return nil, internalError("invalid stored Org CA PEM", nil)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, internalError("failed to parse stored Org CA certificate", err)
	}

	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, internalError("stored Org CA certificate has an unsupported public key", nil)
	}

	return pub, nil
}

func (v *VaultService) encryptLayer2(ctx context.Context, orgID string, value []byte) ([]byte, error) {
	if v.hybridWrites {
		if v.wrapKeys == nil {
			return nil, internalError("hybrid wrap key manager is not configured", nil)
		}
		blob, err := v.wrapKeys.Seal(ctx, orgID, value, []byte(orgID))
		if err != nil {
			return nil, internalError("hybrid encryption failed", err)
		}
		return blob, nil
	}
	orgCAPub, err := v.getOrgCAPublicKey(ctx, orgID)
	if err != nil {
		return nil, err
	}
	eciesOutput, err := crypto.ECIESEncrypt(orgCAPub, value, "envsync-ecies-v1", orgID, []byte(orgID))
	if err != nil {
		return nil, internalError("ECIES encryption failed", err)
	}
	return eciesOutput, nil
}

func classifyMKHWError(err error) error {
	var suiteErr *crypto.UnsupportedSuiteError
	if errors.As(err, &suiteErr) {
		return NewDomainError(ErrorInvalidArgument, suiteErr.Error(), err)
	}
	if errors.Is(err, crypto.ErrMKHWMalformed) || errors.Is(err, crypto.ErrMKHWUnsupportedVersion) {
		return NewDomainError(ErrorInvalidArgument, err.Error(), err)
	}
	return internalError("hybrid decryption failed", err)
}

// decryptEntry performs KMS unwrap (Layer 3) and optionally ECIES unwrap (Layer 2).
// scratch caches DEKs and org-CA material for the caller. A nil scratch is
// owned by this call and wiped before return. logRead records a per-key audit
// row; BatchRead passes false and writes one summary instead.
func (v *VaultService) decryptEntry(ctx context.Context, session *ValidateSessionResponse, entry *store.VaultEntry, clientSideDecrypt bool, scratch *readScratch, logRead bool) (*VaultReadResponse, error) {
	if scratch == nil {
		scratch = newReadScratch()
		defer scratch.close()
	}

	// Layer 3: KMS unwrap. The plaintext DEK stays in scratch until close so
	// keys that share a version do not hit Postgres or HKDF again.
	dek, err := scratch.dek(ctx, v, entry.OrgID, entry.ScopeID, entry.KeyVersionID)
	if err != nil {
		if errors.Is(err, keys.ErrKeyVersionNotFound) || errors.Is(err, keys.ErrKeyVersionRequired) {
			return nil, NewDomainError(ErrorFailedPrecondition, "vault entry key version is unavailable", err)
		}
		return nil, internalError("failed to get vault entry key version", err)
	}

	inner, err := decryptVaultKMS(dek, entry)
	if err != nil {
		return nil, internalError("KMS decryption failed", err)
	}

	resp := &VaultReadResponse{
		ID:           entry.ID,
		OrgID:        entry.OrgID,
		ScopeID:      entry.ScopeID,
		EntryType:    entry.EntryType,
		Key:          entry.Key,
		EnvTypeID:    entry.EnvTypeID,
		KeyVersionID: entry.KeyVersionID,
		Version:      entry.Version,
		CreatedAt:    entry.CreatedAt,
		CreatedBy:    entry.CreatedBy,
	}

	if crypto.IsMKHW(inner) {
		if clientSideDecrypt {
			return nil, NewDomainError(ErrorFailedPrecondition, "hybrid vault entries cannot be client-side decrypted", nil)
		}
		if err := crypto.ValidateMKHW(inner); err != nil {
			return nil, classifyMKHWError(err)
		}
		if v.wrapKeys == nil {
			return nil, internalError("hybrid wrap key manager is not configured", nil)
		}
		plain, err := v.wrapKeys.Open(ctx, entry.OrgID, inner, []byte(entry.OrgID))
		if err != nil {
			return nil, classifyMKHWError(err)
		}
		resp.EncryptedValue = plain
		if logRead {
			_ = v.auditLogger.Log(ctx, entry.OrgID, "vault_read", session.MemberID,
				fmt.Sprintf("Read %s/%s/%s v%d with key version %s",
					entry.ScopeID, entry.EntryType, entry.Key, entry.Version, entry.KeyVersionID), "")
		}
		return resp, nil
	}

	if clientSideDecrypt {
		// BYOK path: return ECIES blob + member wrap data for client-side decryption
		ephPub, wrappedKey, err := scratch.wrapData(ctx, v, entry.OrgID, session.MemberID)
		if err != nil {
			if errors.Is(err, keys.ErrOrgCAWrapNotFound) || errors.Is(err, keys.ErrOrgCAWrapRevoked) {
				return nil, NewDomainError(ErrorFailedPrecondition, "member key wrapping is not available", err)
			}
			return nil, internalError("failed to get member wrap data", err)
		}
		if crypto.IsMemberHybridEnvelope(wrappedKey) {
			return nil, NewDomainError(ErrorFailedPrecondition, "hybrid member wraps cannot be client-side decrypted", nil)
		}

		resp.EncryptedValue = inner
		resp.MemberWrapEphemeralPub = ephPub
		resp.MemberWrappedOrgCAKey = wrappedKey
	} else {
		// Managed path: server-side ECIES unwrap using member's managed key
		// The server needs the member's private key to unwrap the Org CA key
		orgCAPrivKey, unwrapErr := scratch.memberOrgCA(ctx, v, entry.OrgID, session.MemberID)
		if unwrapErr != nil {
			orgCAPrivKey = nil
		}
		rsaBlob, err := v.decryptVaultECIES(ctx, scratch, entry.OrgID, orgCAPrivKey, inner)
		if err != nil {
			if unwrapErr != nil {
				return nil, unwrapErr
			}
			return nil, err
		}

		resp.EncryptedValue = rsaBlob // Layer 1 output for envsync-api to handle
	}

	if logRead {
		_ = v.auditLogger.Log(ctx, entry.OrgID, "vault_read", session.MemberID,
			fmt.Sprintf("Read %s/%s/%s v%d with key version %s",
				entry.ScopeID, entry.EntryType, entry.Key, entry.Version, entry.KeyVersionID), "")
	}

	return resp, nil
}

// decryptVaultKMS unwraps layer 3. Current writes bind the env type into the
// AAD. Older rows were sealed without it, so a mismatch retries the other form
// instead of hiding the value.
func decryptVaultKMS(dek []byte, entry *store.VaultEntry) ([]byte, error) {
	candidates := []string{fmt.Sprintf("%s:%s:%s:%s", entry.EntryType, entry.OrgID, entry.ScopeID, entry.Key)}
	if entry.EnvTypeID != nil && *entry.EnvTypeID != "" {
		withEnv := fmt.Sprintf("%s:%s:%s:%s:%s", entry.EntryType, entry.OrgID, entry.ScopeID, *entry.EnvTypeID, entry.Key)
		candidates = []string{withEnv, candidates[0]}
	}
	var last error
	for _, aad := range candidates {
		plain, err := crypto.Decrypt(dek, entry.EncryptedValue, []byte(aad))
		if err == nil {
			return plain, nil
		}
		last = err
	}
	return nil, last
}

// decryptVaultECIES unwraps layer 2. The member wrap is tried first. If that
// key does not match the ciphertext, the active Org CA private key in durable
// storage is tried. That happens after a CA rotation when new writes use the
// new certificate and existing member wraps still hold the previous key, or
// the reverse.
func (v *VaultService) decryptVaultECIES(ctx context.Context, scratch *readScratch, orgID string, memberOrgCA *ecdsa.PrivateKey, eciesOutput []byte) ([]byte, error) {
	var first error
	if memberOrgCA != nil {
		plain, err := crypto.ECIESDecrypt(memberOrgCA, eciesOutput, "envsync-ecies-v1", orgID, []byte(orgID))
		if err == nil {
			return plain, nil
		}
		first = err
	}
	var plain []byte
	var err error
	if scratch != nil {
		key, loadErr := scratch.durableOrgCA(ctx, v, orgID)
		if loadErr == nil && key != nil {
			plain, err = crypto.ECIESDecrypt(key, eciesOutput, "envsync-ecies-v1", orgID, []byte(orgID))
			if err == nil {
				return plain, nil
			}
		} else {
			err = loadErr
		}
	} else {
		plain, err = v.eciesDecryptWithDurableOrgCA(ctx, orgID, eciesOutput)
		if err == nil {
			return plain, nil
		}
	}
	if first != nil {
		return nil, internalError("ECIES decryption failed", first)
	}
	return nil, internalError("ECIES decryption failed", err)
}

func (v *VaultService) loadDurableOrgCA(ctx context.Context, orgID string) (*ecdsa.PrivateKey, error) {
	if v.dekManager == nil {
		return nil, fmt.Errorf("dek manager is not configured")
	}
	record, err := v.vaultStore.GetOrgCA(ctx, orgID, "")
	if err != nil {
		return nil, err
	}
	if record == nil || len(record.EncryptedPrivateKey) == 0 {
		return nil, fmt.Errorf("durable org CA private key is not available")
	}
	aad := []byte("org-ca-key:" + orgID + ":" + record.SerialNumber)
	keyBytes, err := v.dekManager.DecryptOrgScoped(orgID, record.EncryptedPrivateKey, aad)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroizeBytes(keyBytes)
	return crypto.UnmarshalECPrivateKey(keyBytes)
}

func (v *VaultService) eciesDecryptWithDurableOrgCA(ctx context.Context, orgID string, eciesOutput []byte) ([]byte, error) {
	orgCAKey, err := v.loadDurableOrgCA(ctx, orgID)
	if err != nil {
		return nil, err
	}
	return crypto.ECIESDecrypt(orgCAKey, eciesOutput, "envsync-ecies-v1", orgID, []byte(orgID))
}

// loadMemberPrivateKey opens managed member key material from a certificate row.
// The key is unwrapped in memory only.
func (v *VaultService) loadMemberPrivateKey(orgID string, record *pkistore.CertRecord) (*ecdsa.PrivateKey, error) {
	if record == nil || len(record.EncryptedPrivateKey) == 0 {
		return nil, NewDomainError(ErrorFailedPrecondition, "managed member key is not available", nil)
	}
	if record.CertType != "" && record.CertType != "member" {
		return nil, NewDomainError(ErrorFailedPrecondition, "managed member key is not available", nil)
	}
	if v.orgKeyMgr == nil {
		return nil, internalError("organization key manager is not configured", nil)
	}
	if record.OrgID != "" {
		orgID = record.OrgID
	}
	key, err := keys.OpenMemberPrivateKey(v.orgKeyMgr, orgID, record.SerialNumber, record.EncryptedPrivateKey)
	if err != nil {
		return nil, memberKeyReadError(err)
	}
	return key, nil
}

func memberKeyReadError(err error) error {
	switch {
	case errors.Is(err, keys.ErrMemberKeyUnavailable):
		return NewDomainError(ErrorFailedPrecondition, "managed member key is not available", nil)
	default:
		return NewDomainError(ErrorFailedPrecondition, "managed member key envelope could not be opened", nil)
	}
}

// unwrapOrgCAForManagedMember recovers the Org CA private key for a managed member.
// The member key material is loaded from the certificate row and opened in memory.
func (v *VaultService) unwrapOrgCAForManagedMember(ctx context.Context, orgID, memberID string) (*ecdsa.PrivateKey, error) {
	// Get the member's wrap record to find their cert serial
	wrapRecord, err := v.vaultStore.GetOrgCAWrap(ctx, orgID, memberID)
	if err != nil {
		return nil, internalError("failed to get Org CA wrap", err)
	}
	if wrapRecord == nil {
		return nil, NewDomainError(ErrorFailedPrecondition, "member key wrapping is not available", nil)
	}

	// Load member's encrypted private key using the cert serial from the wrap
	certRecord, err := v.vaultStore.GetCertificateBySerialWithKey(ctx, wrapRecord.CertSerial)
	if err != nil {
		return nil, internalError("failed to get member certificate", err)
	}
	memberPrivKey, err := v.loadMemberPrivateKey(orgID, certRecord)
	if err != nil {
		return nil, err
	}

	// Unwrap the Org CA key using the member's private key via the manager
	orgCAKey, err := v.orgCAWrapMgr.UnwrapOrgCA(ctx, orgID, memberID, memberPrivKey)
	if err != nil {
		if errors.Is(err, keys.ErrOrgCAWrapNotFound) || errors.Is(err, keys.ErrOrgCAWrapRevoked) {
			return nil, NewDomainError(ErrorFailedPrecondition, "member key wrapping is not available", err)
		}
		return nil, internalError("failed to unwrap Org CA key", err)
	}

	return orgCAKey, nil
}

func (v *VaultService) authorize(ctx context.Context, sessionToken, orgID, scope string) (*ValidateSessionResponse, error) {
	session, err := v.sessionService.ValidateSessionFromToken(ctx, sessionToken)
	if err != nil {
		return nil, err
	}
	if !HasScope(session, scope) {
		return nil, NewDomainError(ErrorPermissionDenied, scope+" permission required", nil)
	}
	if session.OrgID != orgID {
		return nil, NewDomainError(ErrorPermissionDenied, "organization access denied", nil)
	}
	return session, nil
}

func validateVaultFields(orgID, scopeID, entryType, key string, keyRequired bool) error {
	fields := []struct {
		name  string
		value string
	}{
		requiredField("org_id", orgID),
		requiredField("scope_id", scopeID),
		requiredField("entry_type", entryType),
	}
	if keyRequired {
		fields = append(fields, requiredField("key", key))
	}
	if err := requireFields(fields...); err != nil {
		return err
	}

	switch entryType {
	case "env", "secret", "gpg":
		return nil
	default:
		return invalidArgument("entry_type must be one of env, secret, or gpg")
	}
}
