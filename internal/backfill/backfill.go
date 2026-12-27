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

// ErrVerifyReadOnly is returned when --verify is combined with a writing run.
var ErrVerifyReadOnly = errors.New("--verify cannot be combined with --dry-run=false")

// Options configures one vault layer-2 backfill.
type Options struct {
	DryRun  bool
	Confirm bool
	// Verify classifies live layer-2 blobs and reports row inventory without writing.
	Verify bool
	// IncludeHistoricalCA opens rows sealed to a pre-rotation Org CA or to
	// another member's wrap and republishes them under the org-wide MKHW
	// boundary. The default is false: only the active durable Org CA is used.
	IncludeHistoricalCA bool
	// Errors receives per-entry failure lines. Nil discards them.
	Errors io.Writer
}

// Report is the count summary printed by the command.
type Report struct {
	Mode      string
	Scanned   int
	Migrated  int
	Skipped   int
	Failed    int
	Live      int
	Deleted   int
	Destroyed int
	LiveMKHW  int
	LiveECIES int
}

func (r Report) String() string {
	if r.Mode == "verify" {
		return fmt.Sprintf("mode=verify scanned=%d live=%d live_mkhw=%d live_ecies=%d deleted=%d destroyed=%d failed=%d\n",
			r.Scanned, r.Live, r.LiveMKHW, r.LiveECIES, r.Deleted, r.Destroyed, r.Failed)
	}
	return fmt.Sprintf("mode=%s scanned=%d migrated=%d skipped=%d failed=%d live=%d deleted=%d destroyed=%d\n",
		r.Mode, r.Scanned, r.Migrated, r.Skipped, r.Failed, r.Live, r.Deleted, r.Destroyed)
}

// Store is the vault and org-CA surface used by a backfill.
type Store interface {
	ListLiveVaultEntries(ctx context.Context) ([]*store.VaultEntry, error)
	CountVaultEntries(ctx context.Context) (store.VaultRowCounts, error)
	ListOrgIntermediateCAs(ctx context.Context, orgID string) ([]*pkistore.CertRecord, error)
	GetOrgCAWraps(ctx context.Context, orgID string) ([]*keys.OrgCAWrapRecord, error)
	GetCertificateBySerialWithKey(ctx context.Context, serialNumber string) (*pkistore.CertRecord, error)
	RewriteVaultEntryLayer2(ctx context.Context, source, migrated *store.VaultEntry) error
}

// Runner rewrites live classical vault layer-2 blobs to MKHW in place.
type Runner struct {
	store    Store
	dek      *keys.AppDEKManager
	wrapKeys *keys.OrgWrapKeyManager
}

// NewRunner constructs a Runner. store, dek, and wrapKeys are required.
func NewRunner(store Store, dek *keys.AppDEKManager, wrapKeys *keys.OrgWrapKeyManager) *Runner {
	return &Runner{store: store, dek: dek, wrapKeys: wrapKeys}
}

var _ Store = (*store.PostgresStore)(nil)

// Validate checks the hybrid flag and commit confirmation.
func Validate(opts Options, hybridWrites bool) error {
	if opts.Verify {
		if !opts.DryRun {
			return ErrVerifyReadOnly
		}
		return nil
	}
	if !hybridWrites {
		return ErrHybridWritesDisabled
	}
	if !opts.DryRun && !opts.Confirm {
		return ErrConfirmRequired
	}
	return nil
}

// Run lists every live vault row and rewrites classical ECIES layer 2 in place
// as MKHW. Already-hybrid live rows are skipped. Soft-deleted and destroyed
// rows are counted and left unchanged.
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

	counts, err := r.store.CountVaultEntries(ctx)
	if err != nil {
		return err
	}
	rep := Report{
		Mode:      "dry-run",
		Live:      counts.Live,
		Deleted:   counts.Deleted,
		Destroyed: counts.Destroyed,
	}
	if opts.Verify {
		rep.Mode = "verify"
	} else if !opts.DryRun {
		rep.Mode = "commit"
	}
	errOut := opts.Errors
	if errOut == nil {
		errOut = io.Discard
	}

	entries, err := r.store.ListLiveVaultEntries(ctx)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		rep.Scanned++
		if opts.Verify {
			r.classifyLive(ctx, entry, &rep, errOut)
			continue
		}
		if err := r.migrateOne(ctx, entry, opts); err != nil {
			if errors.Is(err, errAlreadyHybrid) || errors.Is(err, store.ErrVaultSourceNotLive) || errors.Is(err, store.ErrVaultSourceNotCurrent) {
				rep.Skipped++
				continue
			}
			if errors.Is(err, errHistoricalCA) {
				rep.Skipped++
				logEntryErr(errOut, entry, err)
				continue
			}
			rep.Failed++
			logEntryErr(errOut, entry, err)
			continue
		}
		rep.Migrated++
	}

	if _, err := io.WriteString(out, rep.String()); err != nil {
		return err
	}
	if rep.Failed > 0 {
		return fmt.Errorf("backfill failed for %d of %d live vault entries", rep.Failed, rep.Scanned)
	}
	return nil
}

func logEntryErr(errOut io.Writer, entry *store.VaultEntry, err error) {
	if entry == nil {
		_, _ = fmt.Fprintf(errOut, "unknown-entry: %v\n", err)
		return
	}
	_, _ = fmt.Fprintf(errOut, "%s/%s/%s/%s/%d: %v\n",
		entry.OrgID, entry.ScopeID, entry.EntryType, entry.Key, entry.Version, err)
}

func (r *Runner) classifyLive(ctx context.Context, entry *store.VaultEntry, rep *Report, errOut io.Writer) {
	layer2, err := r.openLayer2(ctx, entry)
	if err != nil {
		rep.Failed++
		logEntryErr(errOut, entry, err)
		return
	}
	if crypto.IsMKHW(layer2) {
		rep.LiveMKHW++
		return
	}
	rep.LiveECIES++
}

var errAlreadyHybrid = errors.New("already hybrid")

var errHistoricalCA = errors.New("sealed to a historical org CA or member wrap; pass --include-historical-ca to move it to the org-wide MKHW boundary")

func (r *Runner) openLayer2(ctx context.Context, entry *store.VaultEntry) ([]byte, error) {
	if entry == nil {
		return nil, fmt.Errorf("vault entry is required")
	}
	dek, err := r.dek.GetDEKByVersion(ctx, entry.OrgID, entry.ScopeID, entry.KeyVersionID)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroizeBytes(dek)
	return openLayer3(dek, entry)
}

func (r *Runner) migrateOne(ctx context.Context, entry *store.VaultEntry, opts Options) error {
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

	plain, err := r.openECIES(ctx, entry.OrgID, layer2, opts.IncludeHistoricalCA)
	if err != nil {
		return err
	}
	defer crypto.ZeroizeBytes(plain)

	if opts.DryRun {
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
	return r.store.RewriteVaultEntryLayer2(ctx, entry, &store.VaultEntry{
		EncryptedValue: sealed,
	})
}

func (r *Runner) openECIES(ctx context.Context, orgID string, blob []byte, includeHistoricalCA bool) ([]byte, error) {
	if includeHistoricalCA {
		return r.openECIESHistorical(ctx, orgID, blob)
	}
	return r.openECIESActiveCA(ctx, orgID, blob)
}

func (r *Runner) openECIESActiveCA(ctx context.Context, orgID string, blob []byte) ([]byte, error) {
	cas, err := r.store.ListOrgIntermediateCAs(ctx, orgID)
	if err != nil {
		return nil, err
	}
	var first error
	hasHistorical := false
	for _, rec := range cas {
		if rec == nil {
			continue
		}
		if rec.Status != "active" {
			if len(rec.EncryptedPrivateKey) > 0 {
				hasHistorical = true
			}
			continue
		}
		plain, openErr := r.decryptECIESWithCA(orgID, rec, blob)
		if openErr == nil {
			return plain, nil
		}
		if first == nil {
			first = openErr
		}
	}
	wraps, err := r.store.GetOrgCAWraps(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if hasHistorical || len(wraps) > 0 {
		return nil, errHistoricalCA
	}
	if first != nil {
		return nil, first
	}
	return nil, fmt.Errorf("durable org CA private key is not available")
}

func (r *Runner) openECIESHistorical(ctx context.Context, orgID string, blob []byte) ([]byte, error) {
	var first error
	wraps, err := r.store.GetOrgCAWraps(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for _, wrap := range wraps {
		plain, openErr := r.decryptECIESWithMemberWrap(ctx, orgID, wrap, blob)
		if openErr == nil {
			return plain, nil
		}
		if first == nil {
			first = openErr
		}
	}

	cas, err := r.store.ListOrgIntermediateCAs(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for _, rec := range cas {
		plain, openErr := r.decryptECIESWithCA(orgID, rec, blob)
		if openErr == nil {
			return plain, nil
		}
		if first == nil {
			first = openErr
		}
	}
	if first != nil {
		return nil, first
	}
	return nil, fmt.Errorf("durable org CA private key is not available")
}

func (r *Runner) decryptECIESWithCA(orgID string, record *pkistore.CertRecord, blob []byte) ([]byte, error) {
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

func (r *Runner) decryptECIESWithMemberWrap(ctx context.Context, orgID string, wrap *keys.OrgCAWrapRecord, blob []byte) ([]byte, error) {
	orgKeyMgr := r.dek.OrgKeyManager()
	if orgKeyMgr == nil {
		return nil, fmt.Errorf("organization key manager is not configured")
	}
	if wrap == nil || wrap.RevokedAt != nil {
		return nil, fmt.Errorf("member wrap is not available")
	}
	cert, err := r.store.GetCertificateBySerialWithKey(ctx, wrap.CertSerial)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, fmt.Errorf("managed member key is not available")
	}
	memberPriv, err := keys.OpenMemberPrivateKey(orgKeyMgr, orgID, wrap.CertSerial, cert.EncryptedPrivateKey)
	if err != nil {
		return nil, err
	}
	orgCABytes, err := crypto.UnwrapMemberWrap(memberPriv, orgID, wrap.EphemeralPub, wrap.WrappedKey)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroizeBytes(orgCABytes)
	orgCAKey, err := crypto.UnmarshalECPrivateKey(orgCABytes)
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
