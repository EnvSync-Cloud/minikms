package backfill

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/envsync-cloud/minikms/internal/crypto"
	"github.com/envsync-cloud/minikms/internal/keys"
	"github.com/envsync-cloud/minikms/internal/pkistore"
	"github.com/envsync-cloud/minikms/internal/store"
)

// ErrHybridWritesDisabled is returned when MINIKMS_HYBRID_KEM_MODE is not on.
var ErrHybridWritesDisabled = errors.New("MINIKMS_HYBRID_KEM_MODE=on is required")

// ErrConfirmRequired is returned when a writing run omits confirmation.
var ErrConfirmRequired = errors.New("real backfill requires --dry-run=false and --confirm")

const createdBy = "minikms-backfill"

// Options configures one vault layer-2 backfill.
type Options struct {
	DryRun  bool
	Confirm bool
}

// Report is the count summary printed by the command.
type Report struct {
	Mode     string
	Scanned  int
	Migrated int
	Skipped  int
	Failed   int
}

func (r Report) String() string {
	return fmt.Sprintf("mode=%s scanned=%d migrated=%d skipped=%d failed=%d\n",
		r.Mode, r.Scanned, r.Migrated, r.Skipped, r.Failed)
}

// Store is the vault and org-CA surface used by a backfill.
type Store interface {
	ListLatestVaultEntries(ctx context.Context) ([]*store.VaultEntry, error)
	WriteVaultEntry(ctx context.Context, entry *store.VaultEntry) error
	GetOrgCA(ctx context.Context, orgID, envID string) (*pkistore.CertRecord, error)
	GetNextVaultVersion(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string) (int, error)
}

// Runner rewrites latest classical vault layer-2 blobs to MKHW.
type Runner struct {
	store    Store
	dek      *keys.AppDEKManager
	wrapKeys *keys.OrgWrapKeyManager
}

// NewRunner constructs a Runner. store, dek, and wrapKeys are required.
func NewRunner(store Store, dek *keys.AppDEKManager, wrapKeys *keys.OrgWrapKeyManager) *Runner {
	return &Runner{store: store, dek: dek, wrapKeys: wrapKeys}
}

// Validate checks the hybrid flag and commit confirmation.
func Validate(opts Options, hybridWrites bool) error {
	if !hybridWrites {
		return ErrHybridWritesDisabled
	}
	if !opts.DryRun && !opts.Confirm {
		return ErrConfirmRequired
	}
	return nil
}

// Run lists the latest live vault row of each key and rewrites classical
// ECIES layer 2 as a new MKHW version. Already-hybrid latest rows are skipped.
func (r *Runner) Run(ctx context.Context, opts Options, hybridWrites bool, out io.Writer) error {
	if err := Validate(opts, hybridWrites); err != nil {
		return err
	}
	if r == nil || r.store == nil || r.dek == nil || r.wrapKeys == nil {
		return fmt.Errorf("backfill runner is not configured")
	}
	if out == nil {
		out = io.Discard
	}

	rep := Report{Mode: "dry-run"}
	if !opts.DryRun {
		rep.Mode = "commit"
	}

	entries, err := r.store.ListLatestVaultEntries(ctx)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		rep.Scanned++
		if err := r.migrateOne(ctx, entry, opts.DryRun); err != nil {
			if errors.Is(err, errAlreadyHybrid) {
				rep.Skipped++
				continue
			}
			rep.Failed++
			continue
		}
		rep.Migrated++
	}

	if _, err := io.WriteString(out, rep.String()); err != nil {
		return err
	}
	if rep.Failed > 0 {
		return fmt.Errorf("backfill failed for %d of %d latest vault entries", rep.Failed, rep.Scanned)
	}
	return nil
}

var errAlreadyHybrid = errors.New("already hybrid")

func (r *Runner) migrateOne(ctx context.Context, entry *store.VaultEntry, dryRun bool) error {
	if entry == nil {
		return fmt.Errorf("vault entry is required")
	}
	dek, err := r.dek.GetDEKByVersion(ctx, entry.OrgID, entry.ScopeID, entry.KeyVersionID)
	if err != nil {
		return err
	}
	defer crypto.ZeroizeBytes(dek)

	layer2, err := openLayer3(dek, entry)
	if err != nil {
		return err
	}
	if crypto.IsMKHW(layer2) {
		return errAlreadyHybrid
	}

	plain, err := r.openECIES(ctx, entry.OrgID, layer2)
	if err != nil {
		return err
	}
	defer crypto.ZeroizeBytes(plain)

	if dryRun {
		return nil
	}

	mkhw, err := r.wrapKeys.Seal(ctx, entry.OrgID, plain, []byte(entry.OrgID))
	if err != nil {
		return err
	}
	aad := layer3AAD(entry)
	sealed, err := crypto.Encrypt(dek, mkhw, []byte(aad))
	if err != nil {
		return err
	}
	version, err := r.store.GetNextVaultVersion(ctx, entry.OrgID, entry.ScopeID, entry.EntryType, entry.Key, entry.EnvTypeID)
	if err != nil {
		return err
	}
	actor := createdBy
	return r.store.WriteVaultEntry(ctx, &store.VaultEntry{
		OrgID:          entry.OrgID,
		ScopeID:        entry.ScopeID,
		EntryType:      entry.EntryType,
		Key:            entry.Key,
		EnvTypeID:      entry.EnvTypeID,
		EncryptedValue: sealed,
		KeyVersionID:   entry.KeyVersionID,
		Version:        version,
		CreatedBy:      &actor,
	})
}

func (r *Runner) openECIES(ctx context.Context, orgID string, blob []byte) ([]byte, error) {
	record, err := r.store.GetOrgCA(ctx, orgID, "")
	if err != nil {
		return nil, err
	}
	if record == nil || len(record.EncryptedPrivateKey) == 0 {
		return nil, fmt.Errorf("durable org CA private key is not available")
	}
	aad := []byte("org-ca-key:" + orgID + ":" + record.SerialNumber)
	keyBytes, err := r.dek.DecryptOrgScoped(orgID, record.EncryptedPrivateKey, aad)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroizeBytes(keyBytes)
	orgCAKey, err := crypto.UnmarshalECPrivateKey(keyBytes)
	if err != nil {
		return nil, err
	}
	return crypto.ECIESDecrypt(orgCAKey, blob, "envsync-ecies-v1", orgID, []byte(orgID))
}

func openLayer3(dek []byte, entry *store.VaultEntry) ([]byte, error) {
	var last error
	for _, aad := range layer3Candidates(entry) {
		plain, err := crypto.Decrypt(dek, entry.EncryptedValue, []byte(aad))
		if err == nil {
			return plain, nil
		}
		last = err
	}
	return nil, last
}

func layer3Candidates(entry *store.VaultEntry) []string {
	base := fmt.Sprintf("%s:%s:%s:%s", entry.EntryType, entry.OrgID, entry.ScopeID, entry.Key)
	if entry.EnvTypeID != nil && *entry.EnvTypeID != "" {
		return []string{
			fmt.Sprintf("%s:%s:%s:%s:%s", entry.EntryType, entry.OrgID, entry.ScopeID, *entry.EnvTypeID, entry.Key),
			base,
		}
	}
	return []string{base}
}

func layer3AAD(entry *store.VaultEntry) string {
	if entry.EnvTypeID != nil && *entry.EnvTypeID != "" {
		return fmt.Sprintf("%s:%s:%s:%s:%s", entry.EntryType, entry.OrgID, entry.ScopeID, *entry.EnvTypeID, entry.Key)
	}
	return fmt.Sprintf("%s:%s:%s:%s", entry.EntryType, entry.OrgID, entry.ScopeID, entry.Key)
}
