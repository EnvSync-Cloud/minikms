package service

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"strings"

	"github.com/envsync-cloud/minikms/internal/store"
)

// MaxVaultBatchReadKeys is the maximum number of keys in one BatchRead.
const MaxVaultBatchReadKeys = 200

// VaultBatchReadRequest reads many keys that share one org, app, entry type, and env.
type VaultBatchReadRequest struct {
	OrgID             string
	ScopeID           string
	EntryType         string
	EnvTypeID         *string
	Keys              []string
	ClientSideDecrypt bool
}

// VaultBatchReadItem is one key's result. Err is a DomainError when set.
// Entry is nil when Err is set.
type VaultBatchReadItem struct {
	Key   string
	Entry *VaultReadResponse
	Err   error
}

// VaultBatchReadResponse preserves request order, including duplicate keys.
type VaultBatchReadResponse struct {
	Items []VaultBatchReadItem
}

// BatchRead loads every requested key in one vault query, unwraps each distinct
// DEK once, and unwraps the org CA once. Authorization is the caller's session
// against req.OrgID. Rows that do not match that org, scope, entry type, and
// env are ignored, so a bad store cannot leak another tenant.
func (v *VaultService) BatchRead(ctx context.Context, sessionToken string, req *VaultBatchReadRequest) (*VaultBatchReadResponse, error) {
	if req == nil {
		return nil, invalidArgument("request is required")
	}
	if err := validateVaultFields(req.OrgID, req.ScopeID, req.EntryType, "", false); err != nil {
		return nil, err
	}
	if len(req.Keys) == 0 {
		return nil, invalidArgument("keys are required")
	}
	if len(req.Keys) > MaxVaultBatchReadKeys {
		return nil, invalidArgument(fmt.Sprintf("batch exceeds maximum of %d keys", MaxVaultBatchReadKeys))
	}
	envTypeID := normalizeEnv(req.EnvTypeID)

	session, err := v.authorize(ctx, sessionToken, req.OrgID, "vault:read")
	if err != nil {
		return nil, err
	}

	queryKeys := uniqueNonEmpty(req.Keys)
	var rows []*store.VaultEntry
	if len(queryKeys) > 0 {
		rows, err = v.vaultStore.GetLatestVaultEntriesByKeys(ctx, req.OrgID, req.ScopeID, req.EntryType, envTypeID, queryKeys)
		if err != nil {
			return nil, internalError("failed to read vault entries", err)
		}
	}

	byKey := make(map[string]*store.VaultEntry, len(rows))
	versionIDs := make([]string, 0, len(rows))
	seenVersion := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		if row == nil || !entryInScope(row, req.OrgID, req.ScopeID, req.EntryType, envTypeID) {
			continue
		}
		byKey[row.Key] = row
		if row.KeyVersionID == "" {
			continue
		}
		if _, ok := seenVersion[row.KeyVersionID]; ok {
			continue
		}
		seenVersion[row.KeyVersionID] = struct{}{}
		versionIDs = append(versionIDs, row.KeyVersionID)
	}

	scratch := newReadScratch()
	defer scratch.close()
	if len(versionIDs) > 0 {
		deks, dekErrs, dekErr := v.dekManager.GetDEKsByVersion(ctx, req.OrgID, req.ScopeID, versionIDs)
		if dekErr != nil {
			for _, dek := range deks {
				zeroize(dek)
			}
			return nil, internalError("failed to get vault entry key version", dekErr)
		}
		scratch.addDEKs(deks, dekErrs)
	}

	items := make([]VaultBatchReadItem, len(req.Keys))
	okCount := 0
	for i, key := range req.Keys {
		items[i].Key = key
		if key == "" {
			items[i].Err = invalidArgument("key is required")
			continue
		}
		entry := byKey[key]
		if entry == nil {
			items[i].Err = NewDomainError(ErrorNotFound, "vault entry not found", nil)
			continue
		}
		resp, decErr := v.decryptEntry(ctx, session, entry, req.ClientSideDecrypt, scratch, false)
		if decErr != nil {
			items[i].Err = decErr
			continue
		}
		items[i].Entry = resp
		okCount++
	}

	_ = v.auditLogger.Log(ctx, req.OrgID, "vault_batch_read", session.MemberID,
		batchAuditDetails(req.ScopeID, req.EntryType, req.Keys, okCount), "")

	return &VaultBatchReadResponse{Items: items}, nil
}

func batchAuditDetails(scopeID, entryType string, keys []string, okCount int) string {
	const maxNames = 3500
	names := strings.Join(keys, ",")
	if len(names) > maxNames {
		names = names[:maxNames] + "…"
	}
	return fmt.Sprintf("Batch-read %s/%s keys=%d ok=%d names=%s", scopeID, entryType, len(keys), okCount, names)
}

func normalizeEnv(envTypeID *string) *string {
	if envTypeID == nil || *envTypeID == "" {
		return nil
	}
	return envTypeID
}

func entryInScope(entry *store.VaultEntry, orgID, scopeID, entryType string, envTypeID *string) bool {
	if entry.OrgID != orgID || entry.ScopeID != scopeID || entry.EntryType != entryType {
		return false
	}
	return sameEnv(entry.EnvTypeID, envTypeID)
}

func sameEnv(a, b *string) bool {
	left := normalizeEnv(a)
	right := normalizeEnv(b)
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func uniqueNonEmpty(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

// readScratch holds plaintext DEKs and org-CA material for one read or one batch.
// close wipes DEK bytes. Callers must not zero those slices themselves.
type readScratch struct {
	deks    map[string][]byte
	dekErrs map[string]error

	memberDone bool
	memberKey  *ecdsa.PrivateKey
	memberErr  error

	durableDone bool
	durableKey  *ecdsa.PrivateKey
	durableErr  error

	wrapDone bool
	wrapPub  []byte
	wrapKey  []byte
	wrapErr  error
}

func newReadScratch() *readScratch {
	return &readScratch{
		deks:    map[string][]byte{},
		dekErrs: map[string]error{},
	}
}

func (s *readScratch) close() {
	if s == nil {
		return
	}
	for id, dek := range s.deks {
		zeroize(dek)
		delete(s.deks, id)
	}
}

func (s *readScratch) addDEKs(keys map[string][]byte, errs map[string]error) {
	if s.deks == nil {
		s.deks = map[string][]byte{}
	}
	if s.dekErrs == nil {
		s.dekErrs = map[string]error{}
	}
	for id, dek := range keys {
		s.deks[id] = dek
	}
	for id, err := range errs {
		s.dekErrs[id] = err
	}
}

func (s *readScratch) dek(ctx context.Context, v *VaultService, orgID, appID, keyVersionID string) ([]byte, error) {
	if err, ok := s.dekErrs[keyVersionID]; ok {
		return nil, err
	}
	if dek, ok := s.deks[keyVersionID]; ok {
		return dek, nil
	}
	dek, err := v.dekManager.GetDEKByVersion(ctx, orgID, appID, keyVersionID)
	if err != nil {
		s.dekErrs[keyVersionID] = err
		return nil, err
	}
	s.deks[keyVersionID] = dek
	return dek, nil
}

func (s *readScratch) memberOrgCA(ctx context.Context, v *VaultService, orgID, memberID string) (*ecdsa.PrivateKey, error) {
	if s.memberDone {
		return s.memberKey, s.memberErr
	}
	s.memberDone = true
	key, err := v.unwrapOrgCAForManagedMember(ctx, orgID, memberID)
	if err != nil {
		s.memberErr = err
		return nil, err
	}
	s.memberKey = key
	return key, nil
}

func (s *readScratch) durableOrgCA(ctx context.Context, v *VaultService, orgID string) (*ecdsa.PrivateKey, error) {
	if s.durableDone {
		return s.durableKey, s.durableErr
	}
	s.durableDone = true
	key, err := v.loadDurableOrgCA(ctx, orgID)
	if err != nil {
		s.durableErr = err
		return nil, err
	}
	s.durableKey = key
	return key, nil
}

func (s *readScratch) wrapData(ctx context.Context, v *VaultService, orgID, memberID string) ([]byte, []byte, error) {
	if s.wrapDone {
		return s.wrapPub, s.wrapKey, s.wrapErr
	}
	s.wrapDone = true
	pub, wrapped, err := v.orgCAWrapMgr.GetWrapData(ctx, orgID, memberID)
	s.wrapPub = pub
	s.wrapKey = wrapped
	s.wrapErr = err
	return pub, wrapped, err
}
