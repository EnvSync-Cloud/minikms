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

	"github.com/envsync-cloud/minikms/internal/crypto"
	"github.com/envsync-cloud/minikms/internal/keys"
	"github.com/envsync-cloud/minikms/internal/pkistore"
	"github.com/envsync-cloud/minikms/internal/store"
	"github.com/envsync-cloud/minikms/internal/testutil"
)

type memBackfillStore struct {
	mu      sync.Mutex
	entries map[string]*store.VaultEntry
	orgCAs  map[string]*pkistore.CertRecord
}

func newMemBackfillStore() *memBackfillStore {
	return &memBackfillStore{
		entries: map[string]*store.VaultEntry{},
		orgCAs:  map[string]*pkistore.CertRecord{},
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

func (s *memBackfillStore) GetOrgCA(_ context.Context, orgID, _ string) (*pkistore.CertRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.orgCAs[orgID]
	if !ok {
		return nil, nil
	}
	cp := *rec
	return &cp, nil
}

func (s *memBackfillStore) GetNextVaultVersion(_ context.Context, orgID, scopeID, entryType, key string, envTypeID *string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	max := 0
	for _, e := range s.entries {
		if e.OrgID == orgID && e.ScopeID == scopeID && e.EntryType == entryType && e.Key == key {
			envMatch := (envTypeID == nil && e.EnvTypeID == nil) ||
				(envTypeID != nil && e.EnvTypeID != nil && *envTypeID == *e.EnvTypeID)
			if envMatch && e.Version > max {
				max = e.Version
			}
		}
	}
	return max + 1, nil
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
	st.orgCAs[orgID] = &pkistore.CertRecord{
		SerialNumber:        "ca1",
		OrgID:               orgID,
		EncryptedPrivateKey: sealedCA,
	}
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
