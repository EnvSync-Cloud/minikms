package keys

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/envsync-cloud/minikms/internal/crypto"
)

// OrgWrapKeyAAD is the AES-GCM AAD for org_wrap_keys.encrypted_private_key.
func OrgWrapKeyAAD(orgID string, suite uint16) []byte {
	return []byte(fmt.Sprintf("wrap-key:%s:%04x", orgID, suite))
}

// BootstrapSessionAAD is the AES-GCM AAD for org_bootstrap_grants.session_token.
func BootstrapSessionAAD(orgID string) []byte {
	return []byte("bootstrap-session:" + orgID)
}

// OrgWrapKeyRecord is one row of org_wrap_keys.
type OrgWrapKeyRecord struct {
	OrgID                 string
	Suite                 uint16
	PublicKey             []byte
	EncryptedPrivateKey   []byte
	CreatedAt             time.Time
}

// OrgWrapKeyStore persists per-org X-Wing wrap keys.
type OrgWrapKeyStore interface {
	GetOrgWrapKey(ctx context.Context, orgID string) (*OrgWrapKeyRecord, error)
	InsertOrgWrapKey(ctx context.Context, rec *OrgWrapKeyRecord) error
}

// OrgWrapKeyManager creates and opens per-org X-Wing wrap keys.
type OrgWrapKeyManager struct {
	store     OrgWrapKeyStore
	orgKeyMgr *OrgKeyManager
}

// NewOrgWrapKeyManager creates a manager. store and orgKeyMgr are required.
func NewOrgWrapKeyManager(store OrgWrapKeyStore, orgKeyMgr *OrgKeyManager) *OrgWrapKeyManager {
	return &OrgWrapKeyManager{store: store, orgKeyMgr: orgKeyMgr}
}

// Seal encrypts plaintext to the org's X-Wing wrap key, creating the key on first use.
func (m *OrgWrapKeyManager) Seal(ctx context.Context, orgID string, plaintext, aad []byte) ([]byte, error) {
	pub, priv, err := m.getOrCreate(ctx, orgID)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroizeBytes(priv)
	return crypto.SealMKHW(pub, plaintext, aad)
}

// Open decrypts an MKHW blob with the org's stored X-Wing wrap key.
// A missing wrap key is an error; Open never creates a replacement key.
func (m *OrgWrapKeyManager) Open(ctx context.Context, orgID string, blob, aad []byte) ([]byte, error) {
	if m == nil || m.store == nil || m.orgKeyMgr == nil {
		return nil, fmt.Errorf("org wrap key manager is not configured")
	}
	if orgID == "" {
		return nil, fmt.Errorf("org ID must not be empty")
	}
	rec, err := m.store.GetOrgWrapKey(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, fmt.Errorf("org wrap key not found")
	}
	_, priv, err := m.openRecord(orgID, rec)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroizeBytes(priv)
	return crypto.OpenMKHW(priv, blob, aad)
}

func (m *OrgWrapKeyManager) getOrCreate(ctx context.Context, orgID string) (pub, priv []byte, err error) {
	if m == nil || m.store == nil || m.orgKeyMgr == nil {
		return nil, nil, fmt.Errorf("org wrap key manager is not configured")
	}
	if orgID == "" {
		return nil, nil, fmt.Errorf("org ID must not be empty")
	}
	rec, err := m.store.GetOrgWrapKey(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}
	if rec != nil {
		return m.openRecord(orgID, rec)
	}

	pub, priv, err = crypto.GenerateXWingKey()
	if err != nil {
		return nil, nil, err
	}
	sealed, err := m.sealPrivate(orgID, crypto.SuiteXWing, priv)
	if err != nil {
		crypto.ZeroizeBytes(priv)
		return nil, nil, err
	}
	insertErr := m.store.InsertOrgWrapKey(ctx, &OrgWrapKeyRecord{
		OrgID:               orgID,
		Suite:               crypto.SuiteXWing,
		PublicKey:           pub,
		EncryptedPrivateKey: sealed,
		CreatedAt:           time.Now().UTC(),
	})
	if insertErr != nil && isUniqueViolation(insertErr) {
		crypto.ZeroizeBytes(priv)
		rec, err = m.store.GetOrgWrapKey(ctx, orgID)
		if err != nil || rec == nil {
			return nil, nil, fmt.Errorf("wrap key conflict: failed to get after concurrent create: %w", err)
		}
		return m.openRecord(orgID, rec)
	}
	if insertErr != nil {
		crypto.ZeroizeBytes(priv)
		return nil, nil, insertErr
	}
	return pub, priv, nil
}

func (m *OrgWrapKeyManager) openRecord(orgID string, rec *OrgWrapKeyRecord) (pub, priv []byte, err error) {
	if rec.Suite != crypto.SuiteXWing {
		return nil, nil, fmt.Errorf("unsupported org wrap key suite 0x%04x", rec.Suite)
	}
	orgKey, err := m.orgKeyMgr.DeriveOrgKey(orgID)
	if err != nil {
		return nil, nil, err
	}
	defer crypto.ZeroizeBytes(orgKey)
	priv, err = crypto.Decrypt(orgKey, rec.EncryptedPrivateKey, OrgWrapKeyAAD(orgID, rec.Suite))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decrypt org wrap key: %w", err)
	}
	return append([]byte(nil), rec.PublicKey...), priv, nil
}

func (m *OrgWrapKeyManager) sealPrivate(orgID string, suite uint16, priv []byte) ([]byte, error) {
	orgKey, err := m.orgKeyMgr.DeriveOrgKey(orgID)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroizeBytes(orgKey)
	return crypto.Encrypt(orgKey, priv, OrgWrapKeyAAD(orgID, suite))
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return true
	}
	return errors.Is(err, errWrapKeyExists)
}

var errWrapKeyExists = errors.New("org wrap key already exists")
