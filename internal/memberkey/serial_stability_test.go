package memberkey

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/envsync-cloud/minikms/internal/keys"
)

// TestWrapInPlaceKeepsSerialAndStatus records DEV-189 decision D2.
// Member key wrap rewrites key material in place. It does not re-issue
// certificates: serial_number and status stay the same, and active
// certificates are not revoked. Past exposure is not revoked by the wrap.
func TestWrapInPlaceKeepsSerialAndStatus(t *testing.T) {
	const wantAction = "not reissued — owner default D2"
	if got := strings.Join(strings.Fields(updateMemberKeySQL), " "); got != "UPDATE certificates SET encrypted_private_key = $1 WHERE id = $2 AND cert_type = 'member'" {
		t.Fatalf("member key update writes more than encrypted_private_key: %q", got)
	}

	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	fx := newBackfillFixture(t, now)
	before := listCertificatesByID(t, fx.store)
	beforeBlobs := fx.store.snapshot()

	var stdout bytes.Buffer
	if err := Run(context.Background(), fx.store, fx.mgr, ModeConfirm, now, &stdout); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	requireNoMaterial(t, "confirm report", stdout.String(), fx.idents, fx.materials)

	var report DryRunReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("confirm report: %v", err)
	}
	if report.ToWrap == 0 || report.Failed != 0 {
		t.Fatalf("confirm report = %s", stdout.String())
	}

	after := listCertificatesByID(t, fx.store)
	reissued, revoked := 0, 0
	if len(after) != len(before) {
		reissued++
		t.Errorf("certificate rows = %d, want %d", len(after), len(before))
	}
	for id, prev := range before {
		next, ok := after[id]
		if !ok {
			reissued++
			t.Errorf("certificate %s was removed", id)
			continue
		}
		if next.SerialNumber != prev.SerialNumber {
			reissued++
			t.Errorf("certificate %s serial_number changed", id)
		}
		if next.Status != prev.Status {
			t.Errorf("certificate %s status changed from %s to %s", id, prev.Status, next.Status)
		}
		if prev.Status != "revoked" && next.Status == "revoked" {
			revoked++
		}
		if next.CertType != prev.CertType || next.OrgID != prev.OrgID || !next.ExpiresAt.Equal(prev.ExpiresAt) {
			t.Errorf("certificate %s identity changed", id)
		}
	}
	for id := range after {
		if _, ok := before[id]; !ok {
			reissued++
			t.Errorf("certificate %s was added", id)
		}
	}

	prevActive, ok := before["raw-active"]
	active, stillThere := after["raw-active"]
	if !ok || !stillThere {
		t.Fatal("active member certificate missing after wrap")
	}
	if active.SerialNumber != prevActive.SerialNumber || active.Status != "active" {
		t.Errorf("active serial did not stay valid: status=%s", active.Status)
	}
	// Legacy raw key material is the past exposure. Wrapping it must not revoke the serial.
	if active.Status == "revoked" {
		t.Error("wrap revoked a certificate whose key material was previously exposed")
	}

	for _, id := range []string{"raw-active", "raw-revoked"} {
		if bytes.Equal(fx.store.blob(id), beforeBlobs[id]) {
			t.Errorf("certificate %s was not wrapped in place", id)
		}
		opened, err := keys.OpenMemberPrivateKey(fx.mgr, fx.orgOf[id], fx.serialOf[id], fx.store.blob(id), false)
		if err != nil {
			t.Fatalf("open wrapped %s: %v", id, err)
		}
		if !opened.PublicKey.Equal(&fx.keys[id].PublicKey) {
			t.Fatalf("wrapped %s does not match the member key", id)
		}
	}
	for _, id := range []string{"wrapped-active", "wrapped-expired", "empty-member", "org-ca", "leaf"} {
		if !bytes.Equal(fx.store.blob(id), beforeBlobs[id]) {
			t.Errorf("certificate %s changed", id)
		}
	}

	if got := recordedReissueAction(reissued, revoked); got != wantAction {
		t.Fatalf("recorded action = %q, want %q (reissued=%d revoked=%d)", got, wantAction, reissued, revoked)
	}
}

func recordedReissueAction(reissued, revoked int) string {
	if reissued == 0 && revoked == 0 {
		return "not reissued — owner default D2"
	}
	if reissued > 0 && revoked > 0 {
		return "reissued and revoked"
	}
	if reissued > 0 {
		return "reissued"
	}
	return "revoked"
}

func listCertificatesByID(t *testing.T, store Store) map[string]Row {
	t.Helper()
	tx, err := store.Begin(context.Background(), true)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	rows, err := tx.ListCertificates(context.Background())
	if rbErr := tx.Rollback(context.Background()); err == nil {
		err = rbErr
	}
	if err != nil {
		t.Fatalf("list certificates: %v", err)
	}
	out := make(map[string]Row, len(rows))
	for _, row := range rows {
		if _, dup := out[row.ID]; dup {
			t.Fatalf("duplicate certificate id %s", row.ID)
		}
		out[row.ID] = row
	}
	return out
}
