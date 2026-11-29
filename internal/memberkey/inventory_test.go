package memberkey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/envsync-cloud/minikms/internal/crypto"
	"github.com/envsync-cloud/minikms/internal/keys"
)

func TestInventoryReportFields(t *testing.T) {
	typ := reflect.TypeOf(InventoryReport{})
	var got []string
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		got = append(got, field.Tag.Get("json"))
		if field.Type.Kind() != reflect.Int {
			t.Fatalf("field %s is %s, want int", field.Name, field.Type.Kind())
		}
	}
	want := []string{"raw_member", "wrapped_member", "empty_member", "skipped_non_member", "failed"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("fields = %v, want %v", got, want)
	}
}

func TestInventoryCounts(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	fx := newBackfillFixture(t, now)
	before := fx.store.snapshot()
	guard := &inventoryGuard{inner: fx.store}

	var stdout bytes.Buffer
	if err := Inventory(context.Background(), guard, fx.mgr, now, &stdout); err != nil {
		t.Fatalf("inventory: %v", err)
	}
	const want = `{"raw_member":2,"wrapped_member":2,"empty_member":1,"skipped_non_member":2,"failed":0}` + "\n"
	if stdout.String() != want {
		t.Fatalf("inventory report = %s", stdout.String())
	}
	materials := append([][]byte{}, fx.materials...)
	materials = append(materials, orgKeyMaterial(t, fx.mgr)...)
	requireNoMaterial(t, "inventory report", stdout.String(), fx.idents, materials)
	if strings.Contains(stdout.String(), testRootKeyHex) {
		t.Fatal("inventory report included the root key")
	}
	assertInventoryReadOnly(t, guard, fx.store, before)

	var check bytes.Buffer
	if err := Run(context.Background(), fx.store, fx.mgr, ModeCheck, now, &check); err != nil {
		t.Fatalf("check: %v", err)
	}
	if check.String() != stdout.String() {
		t.Fatalf("inventory = %s, check = %s", stdout.String(), check.String())
	}
	assertInventoryReadOnly(t, guard, fx.store, before)
}

func TestInventoryUnclassifiedAndNonMember(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	mgr := testBackfillManager(t)
	future := now.Add(24 * time.Hour)
	rawKey := newECKey(t)
	raw := crypto.MarshalECPrivateKey(rawKey)
	t.Cleanup(func() { crypto.ZeroizeBytes(raw) })
	corrupt := []byte{0xff, 0x00, 0x01}
	orgCA := []byte("org-ca-marker")
	rootCA := bytes.Clone(raw)

	store := newMemStore([]Row{
		{
			ID: "raw-member", SerialNumber: "serial-raw-member", CertType: "member",
			OrgID: "org-alpha", Status: "active", ExpiresAt: future, EncryptedPrivateKey: bytes.Clone(raw),
		},
		{
			ID: "empty-nil", SerialNumber: "serial-empty-nil", CertType: "member",
			OrgID: "org-alpha", Status: "active", ExpiresAt: future, EncryptedPrivateKey: nil,
		},
		{
			ID: "empty-zero", SerialNumber: "serial-empty-zero", CertType: "member",
			OrgID: "org-alpha", Status: "pending", ExpiresAt: future, EncryptedPrivateKey: []byte{},
		},
		{
			ID: "corrupt-member", SerialNumber: "serial-corrupt-member", CertType: "member",
			OrgID: "org-alpha", Status: "active", ExpiresAt: future, EncryptedPrivateKey: bytes.Clone(corrupt),
		},
		{
			ID: "org-ca", SerialNumber: "serial-org-ca", CertType: "org_intermediate_ca",
			OrgID: "org-alpha", Status: "active", ExpiresAt: future, EncryptedPrivateKey: bytes.Clone(orgCA),
		},
		{
			ID: "root-ca", SerialNumber: "serial-root-ca", CertType: "root_ca",
			OrgID: "org-alpha", Status: "active", ExpiresAt: future, EncryptedPrivateKey: bytes.Clone(rootCA),
		},
		{
			ID: "leaf", SerialNumber: "serial-leaf", CertType: "leaf",
			OrgID: "org-beta", Status: "active", ExpiresAt: future, EncryptedPrivateKey: []byte("leaf-marker"),
		},
	})
	before := store.snapshot()
	guard := &inventoryGuard{inner: store}
	idents := []string{
		"raw-member", "empty-nil", "empty-zero", "corrupt-member", "org-ca", "root-ca", "leaf",
		"serial-raw-member", "serial-empty-nil", "serial-empty-zero", "serial-corrupt-member",
		"serial-org-ca", "serial-root-ca", "serial-leaf", "org-alpha", "org-beta",
	}
	materials := [][]byte{raw, corrupt, orgCA, rootCA, []byte("leaf-marker")}
	materials = append(materials, orgKeyMaterial(t, mgr)...)

	var stdout bytes.Buffer
	if err := Inventory(context.Background(), guard, mgr, now, &stdout); err != nil {
		t.Fatalf("inventory: %v", err)
	}
	const want = `{"raw_member":1,"wrapped_member":0,"empty_member":2,"skipped_non_member":3,"failed":1}` + "\n"
	if stdout.String() != want {
		t.Fatalf("inventory report = %s", stdout.String())
	}
	requireNoMaterial(t, "inventory report", stdout.String(), idents, materials)
	if strings.Contains(stdout.String(), testRootKeyHex) {
		t.Fatal("inventory report included the root key")
	}
	assertInventoryReadOnly(t, guard, store, before)

	stdout.Reset()
	err := Inventory(context.Background(), guard, mgr, now, failWriter{})
	if err == nil || !strings.Contains(err.Error(), "member key inventory report could not be written") {
		t.Fatalf("report failure = %v", err)
	}
	requireNoMaterial(t, "report failure", err.Error(), idents, materials)
	assertInventoryReadOnly(t, guard, store, before)
}

func TestInventoryErrors(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	mgr := testBackfillManager(t)
	var stdout bytes.Buffer

	if err := Inventory(context.Background(), nil, mgr, now, &stdout); err == nil || stdout.Len() != 0 {
		t.Fatalf("nil store err=%v stdout=%q", err, stdout.String())
	}
	if err := Inventory(context.Background(), &inventoryGuard{inner: newMemStore(nil)}, nil, now, &stdout); err == nil || stdout.Len() != 0 {
		t.Fatalf("nil manager err=%v stdout=%q", err, stdout.String())
	}

	beginErr := errors.New("begin failed")
	beginStore := &inventoryFailStore{beginErr: beginErr}
	err := Inventory(context.Background(), beginStore, mgr, now, &stdout)
	if !errors.Is(err, beginErr) || stdout.Len() != 0 || beginStore.rolled {
		t.Fatalf("begin err=%v stdout=%q rolled=%v", err, stdout.String(), beginStore.rolled)
	}

	listErr := errors.New("list failed")
	listStore := &inventoryFailStore{listErr: listErr}
	err = Inventory(context.Background(), listStore, mgr, now, &stdout)
	if !errors.Is(err, listErr) || stdout.Len() != 0 || !listStore.rolled {
		t.Fatalf("list err=%v stdout=%q rolled=%v", err, stdout.String(), listStore.rolled)
	}

	rbErr := errors.New("rollback failed")
	rbStore := &inventoryFailStore{rbErr: rbErr}
	err = Inventory(context.Background(), rbStore, mgr, now, &stdout)
	if !errors.Is(err, rbErr) || stdout.Len() != 0 || !rbStore.rolled {
		t.Fatalf("rollback err=%v stdout=%q rolled=%v", err, stdout.String(), rbStore.rolled)
	}

	empty := &inventoryFailStore{}
	if err := Inventory(context.Background(), empty, mgr, time.Time{}, &stdout); err != nil {
		t.Fatalf("empty inventory: %v", err)
	}
	if stdout.String() != `{"raw_member":0,"wrapped_member":0,"empty_member":0,"skipped_non_member":0,"failed":0}`+"\n" {
		t.Fatalf("empty report = %s", stdout.String())
	}
	if !empty.rolled || !empty.readOnly {
		t.Fatalf("empty store rolled=%v readOnly=%v", empty.rolled, empty.readOnly)
	}

	if err := Inventory(context.Background(), &inventoryFailStore{}, mgr, now, nil); err != nil {
		t.Fatalf("discard inventory: %v", err)
	}
}

func TestInventoryJSONObject(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	fx := newBackfillFixture(t, now)
	var stdout bytes.Buffer
	if err := Inventory(context.Background(), fx.store, fx.mgr, now, &stdout); err != nil {
		t.Fatalf("inventory: %v", err)
	}
	var got map[string]int
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := map[string]int{
		"raw_member":         2,
		"wrapped_member":     2,
		"empty_member":       1,
		"skipped_non_member": 2,
		"failed":             0,
	}
	if len(got) != len(want) {
		t.Fatalf("json keys = %v", got)
	}
	for key, n := range want {
		if got[key] != n {
			t.Fatalf("%s = %d, want %d", key, got[key], n)
		}
	}
}

func orgKeyMaterial(t *testing.T, mgr *keys.OrgKeyManager) [][]byte {
	t.Helper()
	var out [][]byte
	for _, orgID := range []string{"org-alpha", "org-beta"} {
		out = append(out, mustOrgKey(t, mgr, orgID))
	}
	return out
}

func assertInventoryReadOnly(t *testing.T, guard *inventoryGuard, store *memStore, before map[string][]byte) {
	t.Helper()
	if !guard.began || !guard.readOnly {
		t.Fatalf("begin began=%v readOnly=%v", guard.began, guard.readOnly)
	}
	if guard.updates != 0 || guard.commits != 0 || guard.reads != 0 {
		t.Fatalf("updates=%d commits=%d reads=%d", guard.updates, guard.commits, guard.reads)
	}
	if store.updateCalls != 0 || !store.sameBlobs(before) {
		t.Fatal("inventory changed stored key material")
	}
}

type inventoryGuard struct {
	inner    *memStore
	began    bool
	readOnly bool
	updates  int
	commits  int
	reads    int
}

func (g *inventoryGuard) Begin(ctx context.Context, readOnly bool) (Tx, error) {
	g.began = true
	g.readOnly = readOnly
	if !readOnly {
		return nil, errors.New("inventory requested a writing transaction")
	}
	tx, err := g.inner.Begin(ctx, true)
	if err != nil {
		return nil, err
	}
	return &inventoryGuardTx{guard: g, Tx: tx}, nil
}

type inventoryGuardTx struct {
	guard *inventoryGuard
	Tx
}

func (t *inventoryGuardTx) UpdateMemberKey(context.Context, string, []byte, []byte) error {
	t.guard.updates++
	return errors.New("inventory updated a row")
}

func (t *inventoryGuardTx) ReadMemberKey(ctx context.Context, id string) ([]byte, error) {
	t.guard.reads++
	return t.Tx.ReadMemberKey(ctx, id)
}

func (t *inventoryGuardTx) Commit(context.Context) error {
	t.guard.commits++
	return errors.New("inventory committed")
}

type inventoryFailStore struct {
	beginErr error
	listErr  error
	rbErr    error
	readOnly bool
	rolled   bool
}

func (s *inventoryFailStore) Begin(_ context.Context, readOnly bool) (Tx, error) {
	s.readOnly = readOnly
	if !readOnly {
		return nil, errors.New("inventory requested a writing transaction")
	}
	if s.beginErr != nil {
		return nil, s.beginErr
	}
	return &inventoryFailTx{store: s}, nil
}

type inventoryFailTx struct {
	store *inventoryFailStore
}

func (t *inventoryFailTx) ListCertificates(context.Context) ([]Row, error) {
	if t.store.listErr != nil {
		return nil, t.store.listErr
	}
	return nil, nil
}

func (t *inventoryFailTx) UpdateMemberKey(context.Context, string, []byte, []byte) error {
	return errors.New("inventory updated a row")
}

func (t *inventoryFailTx) ReadMemberKey(context.Context, string) ([]byte, error) {
	return nil, errors.New("inventory reread a row")
}

func (t *inventoryFailTx) Commit(context.Context) error {
	return errors.New("inventory committed")
}

func (t *inventoryFailTx) Rollback(context.Context) error {
	t.store.rolled = true
	return t.store.rbErr
}
