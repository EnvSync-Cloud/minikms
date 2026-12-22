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

func (s *memBackfillStore) ListLatestVaultEntries(context.Context) ([]*store.VaultEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	latest := map[string]*store.VaultEntry{}
	for _, e := range s.entries {
		if e.Destroyed || e.DeletedAt != nil {
			continue
		}
		env := ""
		if e.EnvTypeID != nil {
			env = *e.EnvTypeID
		}
		k := fmt.Sprintf("%s:%s:%s:%s:%s", e.OrgID, e.ScopeID, e.EntryType, e.Key, env)
		if cur, ok := latest[k]; !ok || e.Version > cur.Version {
			cp := *e
			latest[k] = &cp
		}
	}
	out := make([]*store.VaultEntry, 0, len(latest))
	for _, e := range latest {
		out = append(out, e)
	}
	return out, nil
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

func (s *memBackfillStore) CommitMigratedVaultEntry(_ context.Context, source, migrated *store.VaultEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if source == nil || migrated == nil {
		return fmt.Errorf("source and migrated vault entries are required")
	}
	var latestLive *store.VaultEntry
	maxVersion := 0
	for _, e := range s.entries {
		if !sameVaultKey(e, source) {
			continue
		}
		if e.Version > maxVersion {
			maxVersion = e.Version
		}
		if e.Destroyed || e.DeletedAt != nil {
			continue
		}
		if latestLive == nil || e.Version > latestLive.Version {
			latestLive = e
		}
	}
	if latestLive == nil || latestLive.Version != source.Version {
		return store.ErrVaultSourceNotCurrent
	}
	cp := *migrated
	cp.OrgID = source.OrgID
	cp.ScopeID = source.ScopeID
	cp.EntryType = source.EntryType
	cp.Key = source.Key
	cp.EnvTypeID = source.EnvTypeID
	if cp.KeyVersionID == "" {
		cp.KeyVersionID = source.KeyVersionID
	}
	cp.Version = maxVersion + 1
	s.entries[entryID(&cp)] = &cp
	return nil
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
	if buf.String() != "mode=dry-run scanned=2 migrated=1 skipped=1 failed=0\n" {
		t.Fatalf("dry-run report = %q", buf.String())
	}
	if len(st.entries) != 2 {
		t.Fatalf("dry-run wrote rows: %d", len(st.entries))
	}

	buf.Reset()
	if err := runner.Run(ctx, Options{DryRun: false, Confirm: true}, true, &buf); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "mode=commit scanned=2 migrated=1 skipped=1 failed=0\n" {
		t.Fatalf("commit report = %q", buf.String())
	}

	var migrated *store.VaultEntry
	for _, e := range st.entries {
		if e.Key == "LEGACY" && e.Version == 2 {
			migrated = e
		}
	}
	if migrated == nil {
		t.Fatal("legacy key was not rewritten as version 2")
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
		t.Fatalf("plaintext = %q", got)
	}
}

type commitHookStore struct {
	*memBackfillStore
	beforeCommit func()
}

func (s *commitHookStore) CommitMigratedVaultEntry(ctx context.Context, source, migrated *store.VaultEntry) error {
	if s.beforeCommit != nil {
		s.beforeCommit()
		s.beforeCommit = nil
	}
	return s.memBackfillStore.CommitMigratedVaultEntry(ctx, source, migrated)
}

func TestBackfillSkipsWhenNewerWriteLandsBeforeCommit(t *testing.T) {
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
	if buf.String() != "mode=commit scanned=1 migrated=0 skipped=1 failed=0\n" {
		t.Fatalf("report = %q", buf.String())
	}

	var latest *store.VaultEntry
	for _, e := range fx.st.entries {
		if e.Key == "LEGACY" && (latest == nil || e.Version > latest.Version) {
			latest = e
		}
	}
	if latest == nil || latest.Version != 2 || string(latest.EncryptedValue) != string(newer) {
		t.Fatalf("newer value was not preserved: %+v", latest)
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
	if buf.String() != "mode=commit scanned=1 migrated=0 skipped=1 failed=0\n" {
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
		if out.String() != "mode=dry-run scanned=1 migrated=0 skipped=1 failed=0\n" {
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
		if buf.String() != "mode=commit scanned=1 migrated=1 skipped=0 failed=0\n" {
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
	if out.String() != "mode=dry-run scanned=1 migrated=0 skipped=1 failed=0\n" {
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
	if out.String() != "mode=commit scanned=1 migrated=1 skipped=0 failed=0\n" {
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
}
