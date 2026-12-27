package backfill

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/envsync-cloud/minikms/internal/crypto"
	"github.com/envsync-cloud/minikms/internal/keys"
	"github.com/envsync-cloud/minikms/internal/pkistore"
	"github.com/envsync-cloud/minikms/internal/store"
	"github.com/envsync-cloud/minikms/internal/testutil"
)

type memBackfillStore struct {
	mu      sync.Mutex
	entries map[string]*store.VaultEntry
	orgCAs  map[string][]*pkistore.CertRecord
	wraps   []*keys.OrgCAWrapRecord
	certs   map[string]*pkistore.CertRecord
}

func newMemBackfillStore() *memBackfillStore {
	return &memBackfillStore{
		entries: map[string]*store.VaultEntry{},
		orgCAs:  map[string][]*pkistore.CertRecord{},
		certs:   map[string]*pkistore.CertRecord{},
	}
}

func entryID(e *store.VaultEntry) string {
	env := ""
	if e.EnvTypeID != nil {
		env = *e.EnvTypeID
	}
	return fmt.Sprintf("%s:%s:%s:%s:%s:%d", e.OrgID, e.ScopeID, e.EntryType, e.Key, env, e.Version)
}

func (s *memBackfillStore) ListLiveVaultEntries(context.Context) ([]*store.VaultEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*store.VaultEntry, 0, len(s.entries))
	for _, e := range s.entries {
		if e.Destroyed || e.DeletedAt != nil {
			continue
		}
		cp := *e
		if e.EncryptedValue != nil {
			cp.EncryptedValue = append([]byte(nil), e.EncryptedValue...)
		}
		out = append(out, &cp)
	}
	return out, nil
}

func (s *memBackfillStore) CountVaultEntries(context.Context) (store.VaultRowCounts, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var c store.VaultRowCounts
	for _, e := range s.entries {
		switch {
		case e.Destroyed:
			c.Destroyed++
		case e.DeletedAt != nil:
			c.Deleted++
		default:
			c.Live++
		}
	}
	return c, nil
}

func (s *memBackfillStore) WriteVaultEntry(_ context.Context, entry *store.VaultEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *entry
	s.entries[entryID(&cp)] = &cp
	return nil
}

func (s *memBackfillStore) ListOrgIntermediateCAs(_ context.Context, orgID string) ([]*pkistore.CertRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.orgCAs[orgID]
	out := make([]*pkistore.CertRecord, 0, len(src))
	for _, rec := range src {
		cp := *rec
		out = append(out, &cp)
	}
	return out, nil
}

func (s *memBackfillStore) GetOrgCAWraps(_ context.Context, orgID string) ([]*keys.OrgCAWrapRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*keys.OrgCAWrapRecord
	for _, wrap := range s.wraps {
		if wrap.OrgID != orgID {
			continue
		}
		cp := *wrap
		out = append(out, &cp)
	}
	return out, nil
}

func (s *memBackfillStore) GetCertificateBySerialWithKey(_ context.Context, serial string) (*pkistore.CertRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.certs[serial]
	if !ok {
		return nil, nil
	}
	cp := *rec
	return &cp, nil
}

func sameVaultKey(a, b *store.VaultEntry) bool {
	if a.OrgID != b.OrgID || a.ScopeID != b.ScopeID || a.EntryType != b.EntryType || a.Key != b.Key {
		return false
	}
	return (a.EnvTypeID == nil && b.EnvTypeID == nil) ||
		(a.EnvTypeID != nil && b.EnvTypeID != nil && *a.EnvTypeID == *b.EnvTypeID)
}

func (s *memBackfillStore) RewriteVaultEntryLayer2(_ context.Context, source, migrated *store.VaultEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if source == nil || migrated == nil {
		return fmt.Errorf("source and migrated vault entries are required")
	}
	for id, e := range s.entries {
		if !sameVaultKey(e, source) || e.Version != source.Version {
			continue
		}
		if e.Destroyed || e.DeletedAt != nil {
			return store.ErrVaultSourceNotLive
		}
		cp := *e
		cp.EncryptedValue = append([]byte(nil), migrated.EncryptedValue...)
		s.entries[id] = &cp
		return nil
	}
	return store.ErrVaultSourceNotLive
}

type memWrapStore struct {
	mu   sync.Mutex
	rows map[string]*keys.OrgWrapKeyRecord
}

func (s *memWrapStore) GetOrgWrapKey(_ context.Context, orgID string) (*keys.OrgWrapKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.rows[orgID]
	if !ok {
		return nil, nil
	}
	cp := *rec
	return &cp, nil
}

func (s *memWrapStore) InsertOrgWrapKey(_ context.Context, rec *keys.OrgWrapKeyRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rows == nil {
		s.rows = map[string]*keys.OrgWrapKeyRecord{}
	}
	if _, ok := s.rows[rec.OrgID]; ok {
		return errors.New("duplicate")
	}
	cp := *rec
	s.rows[rec.OrgID] = &cp
	return nil
}

func TestValidate(t *testing.T) {
	if err := Validate(Options{DryRun: true}, false); !errors.Is(err, ErrHybridWritesDisabled) {
		t.Fatalf("err = %v", err)
	}
	if err := Validate(Options{DryRun: false}, true); !errors.Is(err, ErrConfirmRequired) {
		t.Fatalf("err = %v", err)
	}
	if err := Validate(Options{DryRun: true}, true); err != nil {
		t.Fatal(err)
	}
	if err := Validate(Options{DryRun: true, Verify: true}, false); err != nil {
		t.Fatal(err)
	}
	if err := Validate(Options{DryRun: false, Verify: true}, true); !errors.Is(err, ErrVerifyReadOnly) {
		t.Fatalf("err = %v", err)
	}
}

func TestBackfillMigratesLatestECIESAndSkipsMKHW(t *testing.T) {
	_, orgKeyMgr, dekMgr, _, _, _, err := testutil.SetupTestKMSStack(testutil.TestRootKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	orgID := "org-bf"
	scopeID := "scope-bf"

	orgCA, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes := crypto.MarshalECPrivateKey(orgCA)
	t.Cleanup(func() { crypto.ZeroizeBytes(keyBytes) })
	sealedCA, err := dekMgr.EncryptOrgScoped(orgID, keyBytes, []byte("org-ca-key:"+orgID+":ca1"))
	if err != nil {
		t.Fatal(err)
	}

	dek, keyVersionID, err := dekMgr.GetOrCreateDEK(ctx, orgID, scopeID)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroizeBytes(dek)

	ecies, err := crypto.ECIESEncrypt(&orgCA.PublicKey, []byte("legacy-secret"), "envsync-ecies-v1", orgID, []byte(orgID))
	if err != nil {
		t.Fatal(err)
	}
	legacyKMS, err := crypto.Encrypt(dek, ecies, []byte("env:"+orgID+":"+scopeID+":LEGACY"))
	if err != nil {
		t.Fatal(err)
	}

	wrapMgr := keys.NewOrgWrapKeyManager(&memWrapStore{rows: map[string]*keys.OrgWrapKeyRecord{}}, orgKeyMgr)
	hybrid, err := wrapMgr.Seal(ctx, orgID, []byte("already-hybrid"), []byte(orgID))
	if err != nil {
		t.Fatal(err)
	}
	hybridKMS, err := crypto.Encrypt(dek, hybrid, []byte("env:"+orgID+":"+scopeID+":HYBRID"))
	if err != nil {
		t.Fatal(err)
	}

	st := newMemBackfillStore()
	st.orgCAs[orgID] = []*pkistore.CertRecord{{
		SerialNumber:        "ca1",
		OrgID:               orgID,
		Status:              "active",
		EncryptedPrivateKey: sealedCA,
	}}
	st.entries["legacy-v1"] = &store.VaultEntry{
		OrgID: orgID, ScopeID: scopeID, EntryType: "env", Key: "LEGACY",
		EncryptedValue: legacyKMS, KeyVersionID: keyVersionID, Version: 1,
	}
	st.entries["hybrid-v1"] = &store.VaultEntry{
		OrgID: orgID, ScopeID: scopeID, EntryType: "env", Key: "HYBRID",
		EncryptedValue: hybridKMS, KeyVersionID: keyVersionID, Version: 1,
	}

	runner := NewRunner(st, dekMgr, wrapMgr)
	var buf bytes.Buffer
	if err := runner.Run(ctx, Options{DryRun: true, Confirm: false}, true, &buf); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "mode=dry-run scanned=2 migrated=1 skipped=1 failed=0 live=2 deleted=0 destroyed=0\n" {
		t.Fatalf("dry-run report = %q", buf.String())
	}
	if len(st.entries) != 2 {
		t.Fatalf("dry-run wrote rows: %d", len(st.entries))
	}

	buf.Reset()
	if err := runner.Run(ctx, Options{DryRun: false, Confirm: true}, true, &buf); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "mode=commit scanned=2 migrated=1 skipped=1 failed=0 live=2 deleted=0 destroyed=0\n" {
		t.Fatalf("commit report = %q", buf.String())
	}

	var migrated *store.VaultEntry
	for _, e := range st.entries {
		if e.Key == "LEGACY" && e.Version == 1 {
			migrated = e
		}
	}
	if migrated == nil {
		t.Fatal("legacy key version 1 was not rewritten in place")
	}
	inner, err := crypto.Decrypt(dek, migrated.EncryptedValue, []byte("env:"+orgID+":"+scopeID+":LEGACY"))
	if err != nil {
		t.Fatal(err)
	}
	if !crypto.IsMKHW(inner) {
		t.Fatal("rewritten layer 2 is not MKHW")
	}
	got, err := wrapMgr.Open(ctx, orgID, inner, []byte(orgID))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "legacy-secret" {
		t.Fatal("rewritten plaintext mismatch")
	}

	buf.Reset()
	if err := runner.Run(ctx, Options{DryRun: false, Confirm: true}, true, &buf); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "mode=commit scanned=2 migrated=0 skipped=2 failed=0 live=2 deleted=0 destroyed=0\n" {
		t.Fatalf("idempotent report = %q", buf.String())
	}
}

type commitHookStore struct {
	*memBackfillStore
	beforeCommit func()
}

func (s *commitHookStore) RewriteVaultEntryLayer2(ctx context.Context, source, migrated *store.VaultEntry) error {
	if s.beforeCommit != nil {
		s.beforeCommit()
		s.beforeCommit = nil
	}
	return s.memBackfillStore.RewriteVaultEntryLayer2(ctx, source, migrated)
}

func TestBackfillRewritesOlderVersionInPlaceWhenNewerWriteLands(t *testing.T) {
	fx := setupLegacyBackfill(t)
	newer := []byte("newer-live-value-not-migrated")
	hooked := &commitHookStore{memBackfillStore: fx.st}
	hooked.beforeCommit = func() {
		if err := fx.st.WriteVaultEntry(context.Background(), &store.VaultEntry{
			OrgID: fx.orgID, ScopeID: fx.scopeID, EntryType: "env", Key: "LEGACY",
			EncryptedValue: newer, KeyVersionID: fx.kvID, Version: 2,
		}); err != nil {
			t.Fatal(err)
		}
	}

	var buf bytes.Buffer
	if err := NewRunner(hooked, fx.dekMgr, fx.wrapMgr).Run(fx.ctx, Options{DryRun: false, Confirm: true}, true, &buf); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "mode=commit scanned=1 migrated=1 skipped=0 failed=0 live=1 deleted=0 destroyed=0\n" {
		t.Fatalf("report = %q", buf.String())
	}

	var v1, v2 *store.VaultEntry
	for _, e := range fx.st.entries {
		if e.Key != "LEGACY" {
			continue
		}
		switch e.Version {
		case 1:
			v1 = e
		case 2:
			v2 = e
		}
	}
	if v2 == nil || string(v2.EncryptedValue) != string(newer) {
		t.Fatal("newer live value was not preserved")
	}
	if v1 == nil {
		t.Fatal("historical version 1 is missing")
	}
	dek, err := fx.dekMgr.GetDEKByVersion(fx.ctx, fx.orgID, fx.scopeID, fx.kvID)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroizeBytes(dek)
	inner, err := crypto.Decrypt(dek, v1.EncryptedValue, []byte("env:"+fx.orgID+":"+fx.scopeID+":LEGACY"))
	if err != nil {
		t.Fatal(err)
	}
	if !crypto.IsMKHW(inner) {
		t.Fatal("historical version 1 was not rewritten to MKHW")
	}
}

func TestBackfillSkipsWhenSourceDeletedBeforeCommit(t *testing.T) {
	fx := setupLegacyBackfill(t)
	hooked := &commitHookStore{memBackfillStore: fx.st}
	hooked.beforeCommit = func() {
		now := time.Now()
		for _, e := range fx.st.entries {
			if e.Key == "LEGACY" {
				e.DeletedAt = &now
			}
		}
	}

	var buf bytes.Buffer
	if err := NewRunner(hooked, fx.dekMgr, fx.wrapMgr).Run(fx.ctx, Options{DryRun: false, Confirm: true}, true, &buf); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "mode=commit scanned=1 migrated=0 skipped=1 failed=0 live=1 deleted=0 destroyed=0\n" {
		t.Fatalf("report = %q", buf.String())
	}
	for _, e := range fx.st.entries {
		if e.Key == "LEGACY" && e.DeletedAt == nil {
			t.Fatalf("deleted source was recreated as version %d", e.Version)
		}
	}
}

type backfillFixture struct {
	ctx     context.Context
	st      *memBackfillStore
	dekMgr  *keys.AppDEKManager
	wrapMgr *keys.OrgWrapKeyManager
	kvID    string
	orgID   string
	scopeID string
}

func setupLegacyBackfill(t *testing.T) *backfillFixture {
	t.Helper()
	_, orgKeyMgr, dekMgr, _, _, _, err := testutil.SetupTestKMSStack(testutil.TestRootKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	orgID := "org-bf-race"
	scopeID := "scope-bf-race"

	orgCA, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes := crypto.MarshalECPrivateKey(orgCA)
	t.Cleanup(func() { crypto.ZeroizeBytes(keyBytes) })
	sealedCA, err := dekMgr.EncryptOrgScoped(orgID, keyBytes, []byte("org-ca-key:"+orgID+":ca1"))
	if err != nil {
		t.Fatal(err)
	}

	dek, keyVersionID, err := dekMgr.GetOrCreateDEK(ctx, orgID, scopeID)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroizeBytes(dek)

	ecies, err := crypto.ECIESEncrypt(&orgCA.PublicKey, []byte("legacy-secret"), "envsync-ecies-v1", orgID, []byte(orgID))
	if err != nil {
		t.Fatal(err)
	}
	legacyKMS, err := crypto.Encrypt(dek, ecies, []byte("env:"+orgID+":"+scopeID+":LEGACY"))
	if err != nil {
		t.Fatal(err)
	}

	st := newMemBackfillStore()
	st.orgCAs[orgID] = []*pkistore.CertRecord{{
		SerialNumber:        "ca1",
		OrgID:               orgID,
		Status:              "active",
		EncryptedPrivateKey: sealedCA,
	}}
	st.entries["legacy-v1"] = &store.VaultEntry{
		OrgID: orgID, ScopeID: scopeID, EntryType: "env", Key: "LEGACY",
		EncryptedValue: legacyKMS, KeyVersionID: keyVersionID, Version: 1,
	}

	return &backfillFixture{
		ctx:     ctx,
		st:      st,
		dekMgr:  dekMgr,
		wrapMgr: keys.NewOrgWrapKeyManager(&memWrapStore{rows: map[string]*keys.OrgWrapKeyRecord{}}, orgKeyMgr),
		kvID:    keyVersionID,
		orgID:   orgID,
		scopeID: scopeID,
	}
}

func TestBackfillOpensECIESWithRotatedOrgCA(t *testing.T) {
	_, orgKeyMgr, dekMgr, _, _, _, err := testutil.SetupTestKMSStack(testutil.TestRootKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	orgID := "org-bf-rot"
	scopeID := "scope-bf-rot"

	oldCA, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newCA, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldBytes := crypto.MarshalECPrivateKey(oldCA)
	newBytes := crypto.MarshalECPrivateKey(newCA)
	t.Cleanup(func() {
		crypto.ZeroizeBytes(oldBytes)
		crypto.ZeroizeBytes(newBytes)
	})
	sealedOld, err := dekMgr.EncryptOrgScoped(orgID, oldBytes, []byte("org-ca-key:"+orgID+":ca-old"))
	if err != nil {
		t.Fatal(err)
	}
	sealedNew, err := dekMgr.EncryptOrgScoped(orgID, newBytes, []byte("org-ca-key:"+orgID+":ca-new"))
	if err != nil {
		t.Fatal(err)
	}

	dek, keyVersionID, err := dekMgr.GetOrCreateDEK(ctx, orgID, scopeID)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroizeBytes(dek)
	ecies, err := crypto.ECIESEncrypt(&oldCA.PublicKey, []byte("pre-rotation"), "envsync-ecies-v1", orgID, []byte(orgID))
	if err != nil {
		t.Fatal(err)
	}
	legacyKMS, err := crypto.Encrypt(dek, ecies, []byte("env:"+orgID+":"+scopeID+":LEGACY"))
	if err != nil {
		t.Fatal(err)
	}

	st := newMemBackfillStore()
	st.orgCAs[orgID] = []*pkistore.CertRecord{
		{SerialNumber: "ca-new", OrgID: orgID, Status: "active", EncryptedPrivateKey: sealedNew},
		{SerialNumber: "ca-old", OrgID: orgID, Status: "revoked", EncryptedPrivateKey: sealedOld},
	}
	st.entries["legacy-v1"] = &store.VaultEntry{
		OrgID: orgID, ScopeID: scopeID, EntryType: "env", Key: "LEGACY",
		EncryptedValue: legacyKMS, KeyVersionID: keyVersionID, Version: 1,
	}

	wrapMgr := keys.NewOrgWrapKeyManager(&memWrapStore{rows: map[string]*keys.OrgWrapKeyRecord{}}, orgKeyMgr)

	t.Run("default skips historical CA", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if err := NewRunner(st, dekMgr, wrapMgr).Run(ctx, Options{DryRun: true, Errors: &errBuf}, true, &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != "mode=dry-run scanned=1 migrated=0 skipped=1 failed=0 live=1 deleted=0 destroyed=0\n" {
			t.Fatalf("default report = %q", out.String())
		}
		if !bytes.Contains(errBuf.Bytes(), []byte("--include-historical-ca")) {
			t.Fatalf("stderr = %q, want --include-historical-ca", errBuf.String())
		}
	})

	t.Run("include historical CA migrates", func(t *testing.T) {
		var buf bytes.Buffer
		if err := NewRunner(st, dekMgr, wrapMgr).Run(ctx, Options{
			DryRun: false, Confirm: true, IncludeHistoricalCA: true,
		}, true, &buf); err != nil {
			t.Fatal(err)
		}
		if buf.String() != "mode=commit scanned=1 migrated=1 skipped=0 failed=0 live=1 deleted=0 destroyed=0\n" {
			t.Fatalf("report = %q", buf.String())
		}
	})
}

func TestBackfillMemberWrapRequiresIncludeHistoricalCA(t *testing.T) {
	_, orgKeyMgr, dekMgr, _, _, _, err := testutil.SetupTestKMSStack(testutil.TestRootKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	orgID := "org-bf-wrap"
	scopeID := "scope-bf-wrap"

	oldCA, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newCA, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	member, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldBytes := crypto.MarshalECPrivateKey(oldCA)
	newBytes := crypto.MarshalECPrivateKey(newCA)
	memberBytes := crypto.MarshalECPrivateKey(member)
	t.Cleanup(func() {
		crypto.ZeroizeBytes(oldBytes)
		crypto.ZeroizeBytes(newBytes)
		crypto.ZeroizeBytes(memberBytes)
	})
	sealedNew, err := dekMgr.EncryptOrgScoped(orgID, newBytes, []byte("org-ca-key:"+orgID+":ca-new"))
	if err != nil {
		t.Fatal(err)
	}
	sealedMember, err := dekMgr.EncryptOrgScoped(orgID, memberBytes, []byte(keys.MemberKeyAAD(orgID, "mem-1")))
	if err != nil {
		t.Fatal(err)
	}
	eph, wrapped, err := crypto.WrapKeyForMember(&member.PublicKey, oldBytes)
	if err != nil {
		t.Fatal(err)
	}

	dek, keyVersionID, err := dekMgr.GetOrCreateDEK(ctx, orgID, scopeID)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroizeBytes(dek)
	ecies, err := crypto.ECIESEncrypt(&oldCA.PublicKey, []byte("cross-member"), "envsync-ecies-v1", orgID, []byte(orgID))
	if err != nil {
		t.Fatal(err)
	}
	legacyKMS, err := crypto.Encrypt(dek, ecies, []byte("env:"+orgID+":"+scopeID+":LEGACY"))
	if err != nil {
		t.Fatal(err)
	}

	st := newMemBackfillStore()
	st.orgCAs[orgID] = []*pkistore.CertRecord{
		{SerialNumber: "ca-new", OrgID: orgID, Status: "active", EncryptedPrivateKey: sealedNew},
	}
	st.certs["mem-1"] = &pkistore.CertRecord{
		SerialNumber: "mem-1", OrgID: orgID, CertType: "member", Status: "active",
		EncryptedPrivateKey: sealedMember,
	}
	st.wraps = []*keys.OrgCAWrapRecord{{
		OrgID: orgID, MemberID: "member-1", CertSerial: "mem-1",
		EphemeralPub: eph, WrappedKey: wrapped,
	}}
	st.entries["legacy-v1"] = &store.VaultEntry{
		OrgID: orgID, ScopeID: scopeID, EntryType: "env", Key: "LEGACY",
		EncryptedValue: legacyKMS, KeyVersionID: keyVersionID, Version: 1,
	}
	wrapMgr := keys.NewOrgWrapKeyManager(&memWrapStore{rows: map[string]*keys.OrgWrapKeyRecord{}}, orgKeyMgr)

	var out, errBuf bytes.Buffer
	if err := NewRunner(st, dekMgr, wrapMgr).Run(ctx, Options{DryRun: true, Errors: &errBuf}, true, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "mode=dry-run scanned=1 migrated=0 skipped=1 failed=0 live=1 deleted=0 destroyed=0\n" {
		t.Fatalf("default report = %q", out.String())
	}
	if !bytes.Contains(errBuf.Bytes(), []byte("--include-historical-ca")) {
		t.Fatalf("stderr = %q, want --include-historical-ca", errBuf.String())
	}

	out.Reset()
	if err := NewRunner(st, dekMgr, wrapMgr).Run(ctx, Options{
		DryRun: false, Confirm: true, IncludeHistoricalCA: true,
	}, true, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "mode=commit scanned=1 migrated=1 skipped=0 failed=0 live=1 deleted=0 destroyed=0\n" {
		t.Fatalf("include-historical-ca report = %q", out.String())
	}
}

func TestBackfillLogsFailedEntry(t *testing.T) {
	fx := setupLegacyBackfill(t)
	fx.st.orgCAs = map[string][]*pkistore.CertRecord{}
	var out, errBuf bytes.Buffer
	err := NewRunner(fx.st, fx.dekMgr, fx.wrapMgr).Run(fx.ctx, Options{
		DryRun: true, Errors: &errBuf,
	}, true, &out)
	if err == nil {
		t.Fatal("expected failure")
	}
	want := fx.orgID + "/" + fx.scopeID + "/env/LEGACY/1:"
	if !bytes.Contains(errBuf.Bytes(), []byte(want)) {
		t.Fatalf("stderr = %q, want prefix %q", errBuf.String(), want)
	}
	if bytes.Contains(errBuf.Bytes(), []byte("legacy-secret")) || bytes.Contains(out.Bytes(), []byte("legacy-secret")) {
		t.Fatal("backfill logs included fixture plaintext")
	}
}

func TestBackfillCoversNonLatestLiveVersions(t *testing.T) {
	fx := setupLegacyBackfill(t)
	dek, err := fx.dekMgr.GetDEKByVersion(fx.ctx, fx.orgID, fx.scopeID, fx.kvID)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroizeBytes(dek)

	orgCA := fx.st.orgCAs[fx.orgID][0]
	keyBytes, err := fx.dekMgr.DecryptOrgScoped(fx.orgID, orgCA.EncryptedPrivateKey, []byte("org-ca-key:"+fx.orgID+":ca1"))
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroizeBytes(keyBytes)
	priv, err := crypto.UnmarshalECPrivateKey(keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	ecies, err := crypto.ECIESEncrypt(&priv.PublicKey, []byte("legacy-v2"), "envsync-ecies-v1", fx.orgID, []byte(fx.orgID))
	if err != nil {
		t.Fatal(err)
	}
	legacyV2, err := crypto.Encrypt(dek, ecies, []byte("env:"+fx.orgID+":"+fx.scopeID+":LEGACY"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.st.WriteVaultEntry(fx.ctx, &store.VaultEntry{
		OrgID: fx.orgID, ScopeID: fx.scopeID, EntryType: "env", Key: "LEGACY",
		EncryptedValue: legacyV2, KeyVersionID: fx.kvID, Version: 2,
	}); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := NewRunner(fx.st, fx.dekMgr, fx.wrapMgr).Run(fx.ctx, Options{DryRun: false, Confirm: true}, true, &buf); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "mode=commit scanned=2 migrated=2 skipped=0 failed=0 live=2 deleted=0 destroyed=0\n" {
		t.Fatalf("report = %q", buf.String())
	}

	seen := map[int]bool{}
	for _, e := range fx.st.entries {
		if e.Key != "LEGACY" || e.DeletedAt != nil || e.Destroyed {
			continue
		}
		inner, err := crypto.Decrypt(dek, e.EncryptedValue, []byte("env:"+fx.orgID+":"+fx.scopeID+":LEGACY"))
		if err != nil {
			t.Fatal(err)
		}
		if !crypto.IsMKHW(inner) {
			t.Fatalf("live version %d is not MKHW", e.Version)
		}
		seen[e.Version] = true
	}
	if !seen[1] || !seen[2] {
		t.Fatalf("expected live versions 1 and 2, got %v", seen)
	}
}

func TestBackfillSkipsSoftDeletedAndDestroyed(t *testing.T) {
	fx := setupLegacyBackfill(t)
	now := time.Now()
	fx.st.entries["gone"] = &store.VaultEntry{
		OrgID: fx.orgID, ScopeID: fx.scopeID, EntryType: "env", Key: "GONE",
		EncryptedValue: []byte("deleted-blob"), KeyVersionID: fx.kvID, Version: 1, DeletedAt: &now,
	}
	fx.st.entries["dead"] = &store.VaultEntry{
		OrgID: fx.orgID, ScopeID: fx.scopeID, EntryType: "env", Key: "DEAD",
		EncryptedValue: []byte("destroyed-blob"), KeyVersionID: fx.kvID, Version: 1, Destroyed: true,
	}

	var buf bytes.Buffer
	if err := NewRunner(fx.st, fx.dekMgr, fx.wrapMgr).Run(fx.ctx, Options{DryRun: false, Confirm: true}, true, &buf); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "mode=commit scanned=1 migrated=1 skipped=0 failed=0 live=1 deleted=1 destroyed=1\n" {
		t.Fatalf("report = %q", buf.String())
	}
	if string(fx.st.entries["gone"].EncryptedValue) != "deleted-blob" {
		t.Fatal("soft-deleted row was rewritten")
	}
	if string(fx.st.entries["dead"].EncryptedValue) != "destroyed-blob" {
		t.Fatal("destroyed row was rewritten")
	}
}

func TestBackfillVerifyModeCounts(t *testing.T) {
	_, orgKeyMgr, dekMgr, _, _, _, err := testutil.SetupTestKMSStack(testutil.TestRootKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	orgID := "org-bf-verify"
	scopeID := "scope-bf-verify"
	orgCA, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes := crypto.MarshalECPrivateKey(orgCA)
	t.Cleanup(func() { crypto.ZeroizeBytes(keyBytes) })
	sealedCA, err := dekMgr.EncryptOrgScoped(orgID, keyBytes, []byte("org-ca-key:"+orgID+":ca1"))
	if err != nil {
		t.Fatal(err)
	}
	dek, keyVersionID, err := dekMgr.GetOrCreateDEK(ctx, orgID, scopeID)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroizeBytes(dek)
	ecies, err := crypto.ECIESEncrypt(&orgCA.PublicKey, []byte("legacy-secret"), "envsync-ecies-v1", orgID, []byte(orgID))
	if err != nil {
		t.Fatal(err)
	}
	legacyKMS, err := crypto.Encrypt(dek, ecies, []byte("env:"+orgID+":"+scopeID+":LEGACY"))
	if err != nil {
		t.Fatal(err)
	}
	wrapMgr := keys.NewOrgWrapKeyManager(&memWrapStore{rows: map[string]*keys.OrgWrapKeyRecord{}}, orgKeyMgr)
	hybrid, err := wrapMgr.Seal(ctx, orgID, []byte("already-hybrid"), []byte(orgID))
	if err != nil {
		t.Fatal(err)
	}
	hybridKMS, err := crypto.Encrypt(dek, hybrid, []byte("env:"+orgID+":"+scopeID+":HYBRID"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	st := newMemBackfillStore()
	st.orgCAs[orgID] = []*pkistore.CertRecord{{
		SerialNumber: "ca1", OrgID: orgID, Status: "active", EncryptedPrivateKey: sealedCA,
	}}
	st.entries["legacy"] = &store.VaultEntry{
		OrgID: orgID, ScopeID: scopeID, EntryType: "env", Key: "LEGACY",
		EncryptedValue: legacyKMS, KeyVersionID: keyVersionID, Version: 1,
	}
	st.entries["hybrid"] = &store.VaultEntry{
		OrgID: orgID, ScopeID: scopeID, EntryType: "env", Key: "HYBRID",
		EncryptedValue: hybridKMS, KeyVersionID: keyVersionID, Version: 1,
	}
	st.entries["gone"] = &store.VaultEntry{
		OrgID: orgID, ScopeID: scopeID, EntryType: "env", Key: "GONE",
		EncryptedValue: []byte("x"), KeyVersionID: keyVersionID, Version: 1, DeletedAt: &now,
	}
	st.entries["dead"] = &store.VaultEntry{
		OrgID: orgID, ScopeID: scopeID, EntryType: "env", Key: "DEAD",
		EncryptedValue: []byte("y"), KeyVersionID: keyVersionID, Version: 1, Destroyed: true,
	}

	var out, errBuf bytes.Buffer
	if err := NewRunner(st, dekMgr, wrapMgr).Run(ctx, Options{DryRun: true, Verify: true, Errors: &errBuf}, false, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "mode=verify scanned=2 live=2 live_mkhw=1 live_ecies=1 deleted=1 destroyed=1 failed=0\n" {
		t.Fatalf("verify report = %q", out.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("stderr = %q", errBuf.String())
	}
	if bytes.Contains(out.Bytes(), []byte("legacy-secret")) {
		t.Fatal("verify report included fixture plaintext")
	}
	if len(st.entries) != 4 {
		t.Fatalf("verify wrote rows: %d", len(st.entries))
	}
}
