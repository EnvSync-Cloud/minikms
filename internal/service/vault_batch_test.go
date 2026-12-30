package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/envsync-cloud/minikms/internal/store"
)

func TestVaultBatchRead(t *testing.T) {
	tc := setupVaultTest(t)
	ctx := context.Background()
	token := createVaultSessionToken(t, tc, []string{"vault:read", "vault:write"})
	envID := "env-1"

	for _, key := range []string{"A", "B", "C"} {
		if _, err := tc.vaultSvc.Write(ctx, token, &VaultWriteRequest{
			OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret", Key: key,
			EnvTypeID: &envID, Value: []byte("value-" + key), CreatedBy: "member-001",
		}); err != nil {
			t.Fatalf("write %s: %v", key, err)
		}
	}

	wrapBefore := tc.orgCAWrapStore.GetCalls()
	dekBefore := tc.dekStore.BatchCalls()
	vaultBefore := tc.vaultStore.batchCalls

	resp, err := tc.vaultSvc.BatchRead(ctx, token, &VaultBatchReadRequest{
		OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret", EnvTypeID: &envID,
		Keys:              []string{"B", "MISSING", "A", "A"},
		ClientSideDecrypt: true,
	})
	if err != nil {
		t.Fatalf("BatchRead: %v", err)
	}
	if tc.dekStore.BatchCalls()-dekBefore != 1 {
		t.Fatalf("DEK batch lookups = %d, want 1", tc.dekStore.BatchCalls()-dekBefore)
	}
	if tc.vaultStore.batchCalls-vaultBefore != 1 {
		t.Fatalf("vault batch queries = %d, want 1", tc.vaultStore.batchCalls-vaultBefore)
	}
	if tc.orgCAWrapStore.GetCalls()-wrapBefore != 1 {
		t.Fatalf("member wrap lookups = %d, want 1", tc.orgCAWrapStore.GetCalls()-wrapBefore)
	}
	if len(resp.Items) != 4 {
		t.Fatalf("items = %d, want 4", len(resp.Items))
	}

	assertBatchOK(t, resp.Items[0], "B")
	assertBatchCode(t, resp.Items[1], "MISSING", ErrorNotFound)
	assertBatchOK(t, resp.Items[2], "A")
	assertBatchOK(t, resp.Items[3], "A")
	if string(resp.Items[2].Entry.EncryptedValue) != string(resp.Items[3].Entry.EncryptedValue) {
		t.Fatal("duplicate key returned different ciphertext")
	}
	single, err := tc.vaultSvc.Read(ctx, token, &VaultReadRequest{
		OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret", Key: "A",
		EnvTypeID: &envID, ClientSideDecrypt: true,
	})
	if err != nil {
		t.Fatalf("single read: %v", err)
	}
	if string(single.EncryptedValue) != string(resp.Items[2].Entry.EncryptedValue) {
		t.Fatal("batch ciphertext does not match Read")
	}
}

func TestVaultBatchRead_ReusesDEKAcrossVersions(t *testing.T) {
	tc := setupVaultTest(t)
	ctx := context.Background()
	token := createVaultSessionToken(t, tc, []string{"vault:read", "vault:write"})

	if _, err := tc.vaultSvc.Write(ctx, token, &VaultWriteRequest{
		OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret", Key: "OLD",
		Value: []byte("old"), CreatedBy: "member-001",
	}); err != nil {
		t.Fatalf("write old: %v", err)
	}
	if _, err := tc.dekManager.RotateDEK(ctx, "org-001", "scope-1"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := tc.vaultSvc.Write(ctx, token, &VaultWriteRequest{
		OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret", Key: "NEW",
		Value: []byte("new"), CreatedBy: "member-001",
	}); err != nil {
		t.Fatalf("write new: %v", err)
	}

	before := tc.dekStore.BatchCalls()
	resp, err := tc.vaultSvc.BatchRead(ctx, token, &VaultBatchReadRequest{
		OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret",
		Keys: []string{"OLD", "NEW"}, ClientSideDecrypt: true,
	})
	if err != nil {
		t.Fatalf("BatchRead: %v", err)
	}
	if tc.dekStore.BatchCalls()-before != 1 {
		t.Fatalf("DEK batch lookups = %d, want 1 for two key versions", tc.dekStore.BatchCalls()-before)
	}
	assertBatchOK(t, resp.Items[0], "OLD")
	assertBatchOK(t, resp.Items[1], "NEW")
	if resp.Items[0].Entry.KeyVersionID == resp.Items[1].Entry.KeyVersionID {
		t.Fatal("rotated keys shared a key version")
	}
}

func TestVaultBatchRead_ManagedUnwrapsOrgCAOnce(t *testing.T) {
	tc := setupVaultTest(t)
	plantManagedMemberMaterial(t, tc, sealTestMemberKey(t, tc, tc.memberKey))
	ctx := context.Background()
	token := createVaultSessionToken(t, tc, []string{"vault:read", "vault:write"})
	for _, key := range []string{"M1", "M2"} {
		if _, err := tc.vaultSvc.Write(ctx, token, &VaultWriteRequest{
			OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret", Key: key,
			Value: []byte("managed-" + key), CreatedBy: "member-001",
		}); err != nil {
			t.Fatalf("write %s: %v", key, err)
		}
	}
	before := tc.vaultStore.wrapCalls.Load()
	resp, err := tc.vaultSvc.BatchRead(ctx, token, &VaultBatchReadRequest{
		OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret",
		Keys: []string{"M1", "M2"},
	})
	if err != nil {
		t.Fatalf("BatchRead: %v", err)
	}
	if got := tc.vaultStore.wrapCalls.Load() - before; got != 1 {
		t.Fatalf("org CA unwrap lookups = %d, want 1", got)
	}
	if string(resp.Items[0].Entry.EncryptedValue) != "managed-M1" || string(resp.Items[1].Entry.EncryptedValue) != "managed-M2" {
		t.Fatalf("managed plaintext = %q, %q", resp.Items[0].Entry.EncryptedValue, resp.Items[1].Entry.EncryptedValue)
	}
}

func TestVaultBatchRead_RejectsBadBatchAndWrongOrg(t *testing.T) {
	tc := setupVaultTest(t)
	ctx := context.Background()
	token := createVaultSessionToken(t, tc, []string{"vault:read"})

	_, err := tc.vaultSvc.BatchRead(ctx, token, &VaultBatchReadRequest{
		OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret",
	})
	if !isKind(err, ErrorInvalidArgument) {
		t.Fatalf("empty batch error = %v", err)
	}

	keys := make([]string, MaxVaultBatchReadKeys+1)
	for i := range keys {
		keys[i] = "k"
	}
	_, err = tc.vaultSvc.BatchRead(ctx, token, &VaultBatchReadRequest{
		OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret", Keys: keys,
	})
	if !isKind(err, ErrorInvalidArgument) {
		t.Fatalf("oversize batch error = %v", err)
	}

	resp, err := tc.vaultSvc.BatchRead(ctx, token, &VaultBatchReadRequest{
		OrgID: "org-OTHER", ScopeID: "scope-1", EntryType: "secret", Keys: []string{"A"},
	})
	if resp != nil {
		t.Fatal("wrong org returned items")
	}
	if !isKind(err, ErrorPermissionDenied) {
		t.Fatalf("wrong org error = %v", err)
	}
	if strings.Contains(err.Error(), "org-OTHER") && strings.Contains(err.Error(), "secret") {
		t.Fatalf("permission error leaked request detail: %v", err)
	}
}

func TestVaultBatchRead_DropsForeignRows(t *testing.T) {
	tc := setupVaultTest(t)
	ctx := context.Background()
	token := createVaultSessionToken(t, tc, []string{"vault:read", "vault:write"})
	if _, err := tc.vaultSvc.Write(ctx, token, &VaultWriteRequest{
		OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret", Key: "MINE",
		Value: []byte("mine"), CreatedBy: "member-001",
	}); err != nil {
		t.Fatalf("write: %v", err)
	}
	tc.vaultSvc.vaultStore = &leakyVaultStore{
		mockVaultStore: tc.vaultStore,
		extra: []*store.VaultEntry{
			{
				ID: "foreign-id", OrgID: "org-OTHER", ScopeID: "scope-1", EntryType: "secret",
				Key: "FOREIGN", EncryptedValue: []byte("other-org-marker-value"),
				KeyVersionID: "kv-other", Version: 1,
			},
			{
				ID: "other-scope", OrgID: "org-001", ScopeID: "scope-OTHER", EntryType: "secret",
				Key: "OTHERSCOPE", EncryptedValue: []byte("other-scope-marker"),
				KeyVersionID: "kv-scope", Version: 1,
			},
		},
	}

	resp, err := tc.vaultSvc.BatchRead(ctx, token, &VaultBatchReadRequest{
		OrgID: "org-001", ScopeID: "scope-1", EntryType: "secret",
		Keys: []string{"MINE", "FOREIGN", "OTHERSCOPE"}, ClientSideDecrypt: true,
	})
	if err != nil {
		t.Fatalf("BatchRead: %v", err)
	}
	assertBatchOK(t, resp.Items[0], "MINE")
	assertBatchCode(t, resp.Items[1], "FOREIGN", ErrorNotFound)
	assertBatchCode(t, resp.Items[2], "OTHERSCOPE", ErrorNotFound)
	for _, item := range resp.Items {
		blob := ""
		if item.Err != nil {
			blob = item.Err.Error()
		}
		if item.Entry != nil {
			blob += item.Entry.OrgID + string(item.Entry.EncryptedValue)
		}
		if strings.Contains(blob, "other-org-marker-value") || strings.Contains(blob, "org-OTHER") || strings.Contains(blob, "other-scope-marker") {
			t.Fatalf("batch leaked foreign data: %s", blob)
		}
	}
}

type leakyVaultStore struct {
	*mockVaultStore
	extra []*store.VaultEntry
}

func (l *leakyVaultStore) GetLatestVaultEntriesByKeys(ctx context.Context, orgID, scopeID, entryType string, envTypeID *string, keys []string) ([]*store.VaultEntry, error) {
	rows, err := l.mockVaultStore.GetLatestVaultEntriesByKeys(ctx, orgID, scopeID, entryType, envTypeID, keys)
	if err != nil {
		return nil, err
	}
	return append(rows, l.extra...), nil
}

func assertBatchOK(t *testing.T, item VaultBatchReadItem, key string) {
	t.Helper()
	if item.Key != key {
		t.Fatalf("key = %q, want %q", item.Key, key)
	}
	if item.Err != nil || item.Entry == nil || len(item.Entry.EncryptedValue) == 0 {
		t.Fatalf("key %s failed: err=%v entry=%v", key, item.Err, item.Entry)
	}
	if item.Entry.OrgID != "org-001" || item.Entry.Key != key {
		t.Fatalf("entry identity = %+v", item.Entry)
	}
}

func assertBatchCode(t *testing.T, item VaultBatchReadItem, key string, kind ErrorKind) {
	t.Helper()
	if item.Key != key {
		t.Fatalf("key = %q, want %q", item.Key, key)
	}
	if item.Entry != nil {
		t.Fatalf("key %s returned an entry with error %v", key, item.Err)
	}
	if !isKind(item.Err, kind) {
		t.Fatalf("key %s error = %v, want %s", key, item.Err, kind)
	}
}

func isKind(err error, kind ErrorKind) bool {
	var domain *DomainError
	return errors.As(err, &domain) && domain.Kind == kind
}
