package keys

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/envsync-cloud/minikms/internal/crypto"
)

// DEKStore defines the interface for persisting encrypted DEKs.
type DEKStore interface {
	// GetActiveKeyVersion returns the currently active key version for an app.
	GetActiveKeyVersion(ctx context.Context, orgID, appID string) (*KeyVersionRecord, error)
	// GetKeyVersion returns an existing key version only when it belongs to the
	// specified org and app. Retired versions remain available for decryption.
	GetKeyVersion(ctx context.Context, orgID, appID, keyVersionID string) (*KeyVersionRecord, error)
	// CreateKeyVersion stores a new encrypted key version.
	CreateKeyVersion(ctx context.Context, record *KeyVersionRecord) error
	// IncrementEncryptionCount atomically increments the encryption count.
	IncrementEncryptionCount(ctx context.Context, keyVersionID string) (int64, error)
	// UpdateKeyStatus updates the key version status.
	UpdateKeyStatus(ctx context.Context, keyVersionID string, status string) error
}

var (
	// ErrKeyVersionRequired indicates that version-aware decryption was requested
	// without identifying the key version that encrypted the ciphertext.
	ErrKeyVersionRequired = errors.New("key version ID is required")
	// ErrKeyVersionNotFound deliberately covers missing and ownership-mismatched
	// versions so callers cannot enumerate another tenant's key versions.
	ErrKeyVersionNotFound = errors.New("key version not found for specified tenant and scope")
)

// KeyVersionRecord represents a stored key version.
type KeyVersionRecord struct {
	ID              string
	OrgID           string
	AppID           string
	KeyType         string // "app_dek"
	Version         int
	EncryptedKey    []byte // DEK encrypted with org master key
	EncryptionCount int64
	MaxEncryptions  int64
	Status          string // active, rotate_pending, retired
}

// AppDEKManager manages per-app data encryption keys.
type AppDEKManager struct {
	orgKeyMgr      *OrgKeyManager
	store          DEKStore
	maxEncryptions int64
}

// NewAppDEKManager creates a new AppDEKManager.
func NewAppDEKManager(orgKeyMgr *OrgKeyManager, store DEKStore, maxEncryptions int64) *AppDEKManager {
	if maxEncryptions <= 0 {
		maxEncryptions = crypto.DefaultMaxEncryptions
	}
	return &AppDEKManager{
		orgKeyMgr:      orgKeyMgr,
		store:          store,
		maxEncryptions: maxEncryptions,
	}
}

// OrgKeyManager returns the organization key manager used to derive org keys.
func (m *AppDEKManager) OrgKeyManager() *OrgKeyManager {
	if m == nil {
		return nil
	}
	return m.orgKeyMgr
}

// GetOrCreateDEK returns the active DEK for an app, creating one if none exists.
// The returned key is the plaintext DEK — callers must handle it securely.
func (m *AppDEKManager) GetOrCreateDEK(ctx context.Context, orgID, appID string) ([]byte, string, error) {
	record, err := m.store.GetActiveKeyVersion(ctx, orgID, appID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to query active key version: %w", err)
	}

	if record != nil {
		dek, err := m.decryptDEK(orgID, record.EncryptedKey)
		if err != nil {
			return nil, "", err
		}
		return dek, record.ID, nil
	}

	dek, keyID, err := m.createNewDEK(ctx, orgID, appID, 1)
	if err != nil && strings.Contains(err.Error(), "idx_key_versions_active") {
		// Concurrent request already created the DEK — retry the get
		record, err = m.store.GetActiveKeyVersion(ctx, orgID, appID)
		if err != nil || record == nil {
			return nil, "", fmt.Errorf("DEK conflict: failed to get after concurrent create: %w", err)
		}
		dek, err = m.decryptDEK(orgID, record.EncryptedKey)
		if err != nil {
			return nil, "", err
		}
		return dek, record.ID, nil
	}
	return dek, keyID, err
}

// GetDEKByVersion returns the existing DEK identified by keyVersionID after
// verifying that it belongs to orgID and appID. This method never creates a
// key and permits retired versions so historical ciphertext remains
// decryptable after rotation.
func (m *AppDEKManager) GetDEKByVersion(ctx context.Context, orgID, appID, keyVersionID string) ([]byte, error) {
	if keyVersionID == "" {
		return nil, ErrKeyVersionRequired
	}

	record, err := m.store.GetKeyVersion(ctx, orgID, appID, keyVersionID)
	if err != nil {
		return nil, fmt.Errorf("failed to query key version: %w", err)
	}
	if record == nil || record.KeyType != "app_dek" {
		return nil, ErrKeyVersionNotFound
	}

	dek, err := m.decryptDEK(orgID, record.EncryptedKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt key version: %w", err)
	}
	return dek, nil
}

// RotateDEK creates a new key version for an app, retiring the current one.
func (m *AppDEKManager) RotateDEK(ctx context.Context, orgID, appID string) (string, error) {
	current, err := m.store.GetActiveKeyVersion(ctx, orgID, appID)
	if err != nil {
		return "", fmt.Errorf("failed to query current key version: %w", err)
	}

	newVersion := 1
	if current != nil {
		if err := m.store.UpdateKeyStatus(ctx, current.ID, string(crypto.KeyStatusRetired)); err != nil {
			return "", fmt.Errorf("failed to retire current key: %w", err)
		}
		newVersion = current.Version + 1
	}

	_, keyVersionID, err := m.createNewDEK(ctx, orgID, appID, newVersion)
	if err != nil {
		return "", err
	}
	return keyVersionID, nil
}

// IncrementAndCheckRotation atomically increments the encryption count and
// returns whether rotation is needed.
func (m *AppDEKManager) IncrementAndCheckRotation(ctx context.Context, keyVersionID string) (crypto.KeyStatus, error) {
	newCount, err := m.store.IncrementEncryptionCount(ctx, keyVersionID)
	if err != nil {
		return "", fmt.Errorf("failed to increment encryption count: %w", err)
	}

	status, err := crypto.CheckEncryptionCount(newCount, m.maxEncryptions)
	if err != nil {
		return "", err
	}

	if status != crypto.KeyStatusActive {
		if err := m.store.UpdateKeyStatus(ctx, keyVersionID, string(status)); err != nil {
			return "", fmt.Errorf("failed to update key status: %w", err)
		}
	}

	return status, nil
}

func (m *AppDEKManager) createNewDEK(ctx context.Context, orgID, appID string, version int) ([]byte, string, error) {
	dek, err := crypto.GenerateKey()
	if err != nil {
		return nil, "", fmt.Errorf("failed to generate DEK: %w", err)
	}

	encryptedDEK, err := m.encryptDEK(orgID, dek)
	if err != nil {
		return nil, "", err
	}

	record := &KeyVersionRecord{
		OrgID:           orgID,
		AppID:           appID,
		KeyType:         "app_dek",
		Version:         version,
		EncryptedKey:    encryptedDEK,
		EncryptionCount: 0,
		MaxEncryptions:  m.maxEncryptions,
		Status:          string(crypto.KeyStatusActive),
	}

	if err := m.store.CreateKeyVersion(ctx, record); err != nil {
		return nil, "", fmt.Errorf("failed to store key version: %w", err)
	}

	return dek, record.ID, nil
}

func (m *AppDEKManager) encryptDEK(orgID string, dek []byte) ([]byte, error) {
	orgKey, err := m.orgKeyMgr.DeriveOrgKey(orgID)
	if err != nil {
		return nil, fmt.Errorf("failed to derive org key: %w", err)
	}
	defer zeroize(orgKey)

	aad := []byte("dek:" + orgID)
	encrypted, err := crypto.Encrypt(orgKey, dek, aad)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt DEK: %w", err)
	}
	return encrypted, nil
}

func (m *AppDEKManager) decryptDEK(orgID string, encryptedDEK []byte) ([]byte, error) {
	orgKey, err := m.orgKeyMgr.DeriveOrgKey(orgID)
	if err != nil {
		return nil, fmt.Errorf("failed to derive org key: %w", err)
	}
	defer zeroize(orgKey)

	aad := []byte("dek:" + orgID)
	dek, err := crypto.Decrypt(orgKey, encryptedDEK, aad)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt DEK: %w", err)
	}
	return dek, nil
}

// EncryptOrgScoped seals a blob with the org master key.
func (m *AppDEKManager) EncryptOrgScoped(orgID string, plaintext, aad []byte) ([]byte, error) {
	if m == nil || m.orgKeyMgr == nil {
		return nil, fmt.Errorf("org key manager is not configured")
	}
	orgKey, err := m.orgKeyMgr.DeriveOrgKey(orgID)
	if err != nil {
		return nil, fmt.Errorf("failed to derive org key: %w", err)
	}
	defer zeroize(orgKey)
	sealed, err := crypto.Encrypt(orgKey, plaintext, aad)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt org-scoped blob: %w", err)
	}
	return sealed, nil
}

// DecryptOrgScoped decrypts a blob that was sealed with the org master key.
// Vault reads use it to recover an Org CA private key when a member wrap lags
// a CA rotation.
func (m *AppDEKManager) DecryptOrgScoped(orgID string, ciphertext, aad []byte) ([]byte, error) {
	if m == nil || m.orgKeyMgr == nil {
		return nil, fmt.Errorf("org key manager is not configured")
	}
	orgKey, err := m.orgKeyMgr.DeriveOrgKey(orgID)
	if err != nil {
		return nil, fmt.Errorf("failed to derive org key: %w", err)
	}
	defer zeroize(orgKey)
	plain, err := crypto.Decrypt(orgKey, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt org-scoped blob: %w", err)
	}
	return plain, nil
}
