package memberkey

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/envsync-cloud/minikms/internal/crypto"
	"github.com/envsync-cloud/minikms/internal/keys"
)

// InventoryReport is the counts-only result of a member private-key inventory.
// It has no key material and no row identifiers.
type InventoryReport struct {
	RawMember        int `json:"raw_member"`
	WrappedMember    int `json:"wrapped_member"`
	EmptyMember      int `json:"empty_member"`
	SkippedNonMember int `json:"skipped_non_member"`
	Failed           int `json:"failed"`
}

// Inventory classifies certificate rows and writes a counts-only report.
// The transaction is read-only and is rolled back. No row is updated.
// The report does not include key material or row identifiers.
func Inventory(ctx context.Context, store Store, mgr *keys.OrgKeyManager, now time.Time, out io.Writer) error {
	if store == nil || mgr == nil {
		return fmt.Errorf("member key inventory is not configured")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if out == nil {
		out = io.Discard
	}

	tx, err := store.Begin(ctx, true)
	if err != nil {
		return err
	}
	finished := false
	defer func() {
		if !finished {
			_ = tx.Rollback(ctx)
		}
	}()

	report, opErr := countInventory(ctx, tx, mgr, now)
	finished = true
	rbErr := tx.Rollback(ctx)
	if opErr != nil {
		return opErr
	}
	if rbErr != nil {
		return rbErr
	}
	return writeInventory(out, report)
}

func countInventory(ctx context.Context, tx Tx, mgr *keys.OrgKeyManager, now time.Time) (InventoryReport, error) {
	rows, err := tx.ListCertificates(ctx)
	if err != nil {
		return InventoryReport{}, err
	}
	defer zeroizeInventoryRows(rows)

	var scrub secretBufs
	defer scrub.zeroize()

	// ModeCheck classifies only. It does not build wrap jobs.
	counted, _, _ := classify(rows, mgr, ModeCheck, now, &scrub)
	return InventoryReport{
		RawMember:        counted.raw,
		WrappedMember:    counted.wrapped,
		EmptyMember:      counted.empty,
		SkippedNonMember: counted.skipped,
		Failed:           counted.failed,
	}, nil
}

func zeroizeInventoryRows(rows []Row) {
	for i := range rows {
		crypto.ZeroizeBytes(rows[i].EncryptedPrivateKey)
		rows[i].EncryptedPrivateKey = nil
	}
}

func writeInventory(out io.Writer, report InventoryReport) error {
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(report); err != nil {
		return fmt.Errorf("member key inventory report could not be written: %w", err)
	}
	return nil
}
