package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/envsync-cloud/minikms/internal/audit"
	"github.com/envsync-cloud/minikms/internal/auth"
	"github.com/envsync-cloud/minikms/internal/authn"
	"github.com/envsync-cloud/minikms/internal/keys"
	"github.com/envsync-cloud/minikms/internal/pki"
	"github.com/envsync-cloud/minikms/internal/pkistore"
	"github.com/envsync-cloud/minikms/internal/store"
)

// --- Test mocks ---

type mockTokenRegistry struct {
	mu           sync.RWMutex
	tokens       map[string]*auth.TokenEntry
	grantOrg     string
	memberSerial string
	sealed       []byte
	storeErr     error
	policy       *mockPolicyStore
	policyOrg    string
}

func newMockTokenRegistry() *mockTokenRegistry {
	return &mockTokenRegistry{tokens: make(map[string]*auth.TokenEntry)}
}

func (m *mockTokenRegistry) StoreToken(_ context.Context, e *auth.TokenEntry) error {
	m.mu.Lock()
	if m.storeErr != nil {
		err := m.storeErr
		m.mu.Unlock()
		return err
	}
	cp := *e
	m.tokens[e.JTI] = &cp
	policy := m.policy
	orgID := m.policyOrg
	m.mu.Unlock()
	if policy != nil && orgID != "" {
		policy.addToken(orgID, e.SubjectHash, &cp)
	}
	return nil
}

func (m *mockTokenRegistry) GetToken(_ context.Context, jti string) (*auth.TokenEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.tokens[jti]
	if !ok {
		return nil, nil
	}
	cp := *e
	return &cp, nil
}

func (m *mockTokenRegistry) RevokeToken(_ context.Context, jti string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.tokens[jti]
	if !ok {
		return fmt.Errorf("token not found")
	}
	e.Revoked = true
	return nil
}

func (m *mockTokenRegistry) CleanupExpired(_ context.Context) error { return nil }

func (m *mockTokenRegistry) ClaimBootstrapSession(_ context.Context, orgID string, entry *auth.TokenEntry, sealed []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.grantOrg == orgID {
		return false, nil
	}
	m.grantOrg = orgID
	m.memberSerial = entry.CertSerial
	m.sealed = append([]byte(nil), sealed...)
	cp := *entry
	m.tokens[entry.JTI] = &cp
	return true, nil
}

func (m *mockTokenRegistry) RecoverBootstrapSession(context.Context, string) ([]byte, string, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.grantOrg == "" {
		return nil, "", false, nil
	}
	return append([]byte(nil), m.sealed...), m.memberSerial, true, nil
}

func (m *mockTokenRegistry) ReplaceBootstrapSession(_ context.Context, orgID, oldJTI string, previousSealed []byte, entry *auth.TokenEntry, sealed []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.grantOrg != orgID {
		return fmt.Errorf("bootstrap grant is missing")
	}
	if !bytes.Equal(m.sealed, previousSealed) {
		return store.ErrBootstrapGrantChanged
	}
	if oldJTI != "" {
		if previous, ok := m.tokens[oldJTI]; ok {
			previous.Revoked = true
		}
	}
	cp := *entry
	m.tokens[entry.JTI] = &cp
	m.sealed = append([]byte(nil), sealed...)
	m.memberSerial = entry.CertSerial
	return nil
}

func (m *mockTokenRegistry) BootstrapGrantUsed(context.Context, string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.grantOrg != "", nil
}

type mockCertStore struct {
	mu    sync.RWMutex
	certs map[string]*pkistore.CertRecord
	orgCA map[string]*pkistore.CertRecord
}

func newMockCertStore() *mockCertStore {
	return &mockCertStore{
		certs: make(map[string]*pkistore.CertRecord),
		orgCA: make(map[string]*pkistore.CertRecord),
	}
}

func (m *mockCertStore) StoreCertificate(_ context.Context, rec *pkistore.CertRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *rec
	m.certs[rec.SerialNumber] = &cp
	if rec.CertType == "org_intermediate_ca" {
		m.orgCA[rec.OrgID] = &cp
	}
	return nil
}

func (m *mockCertStore) StoreCertificateWithKey(_ context.Context, rec *pkistore.CertRecord) error {
	return m.StoreCertificate(context.Background(), rec)
}

func (m *mockCertStore) GetCertificateBySerial(_ context.Context, serial string) (*pkistore.CertRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.certs[serial]
	if !ok {
		return nil, nil
	}
	cp := *rec
	return &cp, nil
}

func (m *mockCertStore) GetCertificateBySerialWithKey(_ context.Context, serial string) (*pkistore.CertRecord, error) {
	return m.GetCertificateBySerial(context.Background(), serial)
}

func (m *mockCertStore) GetOrgCA(_ context.Context, orgID, envID string) (*pkistore.CertRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.orgCA[orgID]
	if !ok {
		return nil, nil
	}
	cp := *rec
	return &cp, nil
}

func (m *mockCertStore) GetPendingOrgCA(_ context.Context, orgID string) (*pkistore.CertRecord, error) {
	return nil, nil
}

func (m *mockCertStore) ActivatePendingOrgCA(_ context.Context, orgID, newSerial, certPEM string, encryptedKey []byte) error {
	return nil
}

func (m *mockCertStore) UpdateCertificateStatus(_ context.Context, serial, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.certs[serial]
	if !ok {
		return fmt.Errorf("not found")
	}
	rec.Status = status
	return nil
}

func (m *mockCertStore) InsertCRLEntry(_ context.Context, _ *pkistore.CRLEntryRecord) error {
	return nil
}

func (m *mockCertStore) GetCRLEntries(_ context.Context, _ string) ([]pkistore.CRLEntryRecord, error) {
	return nil, nil
}

func (m *mockCertStore) GetNextCRLNumber(_ context.Context, _ string) (int64, error) {
	return 1, nil
}

func (m *mockCertStore) GetCertRevocationEntry(_ context.Context, _ string) (*pkistore.CRLEntryRecord, error) {
	return nil, nil
}

type mockPolicyStore struct {
	mu           sync.RWMutex
	policies     map[string]*store.OrgSecurityPolicy
	tokens       map[string][]*auth.TokenEntry
	revokeErr    error
	registry     *mockTokenRegistry
	subjectLocks map[string]*sync.Mutex
}

func newMockPolicyStore() *mockPolicyStore {
	return &mockPolicyStore{
		policies:     make(map[string]*store.OrgSecurityPolicy),
		tokens:       make(map[string][]*auth.TokenEntry),
		subjectLocks: make(map[string]*sync.Mutex),
	}
}

func (m *mockPolicyStore) GetOrgSecurityPolicy(_ context.Context, orgID string) (*store.OrgSecurityPolicy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if p, ok := m.policies[orgID]; ok {
		cp := *p
		return &cp, nil
	}
	return &store.OrgSecurityPolicy{
		OrgID:              orgID,
		SessionDurationSec: 3600,
		MaxSessionTokens:   10,
	}, nil
}

func scopedTokenKey(orgID, subjectHash string) string {
	return orgID + "\x00" + subjectHash
}

func (m *mockPolicyStore) addToken(orgID, subjectHash string, entry *auth.TokenEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := scopedTokenKey(orgID, subjectHash)
	m.tokens[key] = append(m.tokens[key], entry)
}

func (m *mockPolicyStore) GetTokensBySubject(_ context.Context, orgID, subjectHash string) ([]*auth.TokenEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var result []*auth.TokenEntry
	for _, e := range m.tokens[scopedTokenKey(orgID, subjectHash)] {
		cp := *e
		result = append(result, &cp)
	}
	return result, nil
}

func (m *mockPolicyStore) RevokeTokensBySubject(_ context.Context, orgID, subjectHash string) (int, error) {
	return m.revokeSubject(orgID, subjectHash, "")
}

func (m *mockPolicyStore) RevokeTokensBySubjectExcept(_ context.Context, orgID, subjectHash, keepJTI string) (int, error) {
	return m.revokeSubject(orgID, subjectHash, keepJTI)
}

func (m *mockPolicyStore) lockSubject(orgID, subjectHash string) func() {
	m.mu.Lock()
	if m.subjectLocks == nil {
		m.subjectLocks = make(map[string]*sync.Mutex)
	}
	key := scopedTokenKey(orgID, subjectHash)
	lk := m.subjectLocks[key]
	if lk == nil {
		lk = &sync.Mutex{}
		m.subjectLocks[key] = lk
	}
	m.mu.Unlock()
	lk.Lock()
	return lk.Unlock
}

func (m *mockPolicyStore) PersistAndRetainMachineSession(_ context.Context, orgID, subjectHash string, entry *auth.TokenEntry, keep int, extraSubjectHashes []string) error {
	if orgID == "" || subjectHash == "" || entry == nil || entry.JTI == "" {
		return fmt.Errorf("machine session persist fields are required")
	}
	if keep < 1 {
		keep = 1
	}
	unlock := m.lockSubject(orgID, subjectHash)
	defer unlock()

	if !entry.ExpiresAt.After(time.Now()) {
		return fmt.Errorf("issued machine session is no longer live")
	}

	if m.registry != nil {
		m.registry.mu.Lock()
		storeErr := m.registry.storeErr
		m.registry.mu.Unlock()
		if storeErr != nil {
			return storeErr
		}
	}

	m.mu.RLock()
	retainErr := m.revokeErr
	m.mu.RUnlock()

	cp := *entry
	m.addToken(orgID, subjectHash, &cp)
	if m.registry != nil {
		m.registry.mu.Lock()
		if m.registry.storeErr != nil {
			err := m.registry.storeErr
			m.registry.mu.Unlock()
			m.removeToken(orgID, subjectHash, entry.JTI)
			return err
		}
		m.registry.tokens[entry.JTI] = &cp
		m.registry.mu.Unlock()
	}

	if retainErr != nil {
		m.removeToken(orgID, subjectHash, entry.JTI)
		if m.registry != nil {
			m.registry.mu.Lock()
			delete(m.registry.tokens, entry.JTI)
			m.registry.mu.Unlock()
		}
		return retainErr
	}

	if _, err := m.retainNewest(orgID, subjectHash, entry.JTI, keep); err != nil {
		m.removeToken(orgID, subjectHash, entry.JTI)
		if m.registry != nil {
			m.registry.mu.Lock()
			delete(m.registry.tokens, entry.JTI)
			m.registry.mu.Unlock()
		}
		return err
	}
	for _, h := range extraSubjectHashes {
		if h == "" || h == subjectHash {
			continue
		}
		if _, err := m.revokeSubject(orgID, h, entry.JTI); err != nil {
			m.removeToken(orgID, subjectHash, entry.JTI)
			if m.registry != nil {
				m.registry.mu.Lock()
				delete(m.registry.tokens, entry.JTI)
				m.registry.mu.Unlock()
			}
			return err
		}
	}

	now := time.Now()
	m.mu.RLock()
	live := false
	for _, e := range m.tokens[scopedTokenKey(orgID, subjectHash)] {
		if e.JTI == entry.JTI && !e.Revoked && e.ExpiresAt.After(now) {
			live = true
			break
		}
	}
	m.mu.RUnlock()
	if !live {
		m.removeToken(orgID, subjectHash, entry.JTI)
		if m.registry != nil {
			m.registry.mu.Lock()
			delete(m.registry.tokens, entry.JTI)
			m.registry.mu.Unlock()
		}
		return fmt.Errorf("issued machine session was revoked during retention")
	}
	return nil
}

func (m *mockPolicyStore) removeToken(orgID, subjectHash, jti string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := scopedTokenKey(orgID, subjectHash)
	entries := m.tokens[key]
	out := entries[:0]
	for _, e := range entries {
		if e.JTI != jti {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		delete(m.tokens, key)
		return
	}
	m.tokens[key] = out
}

func (m *mockPolicyStore) RevokeTokensBySubjectKeepNewest(_ context.Context, orgID, subjectHash, keepJTI string, keep int) (int, error) {
	m.mu.Lock()
	if m.revokeErr != nil {
		err := m.revokeErr
		m.mu.Unlock()
		return 0, err
	}
	m.mu.Unlock()
	return m.retainNewest(orgID, subjectHash, keepJTI, keep)
}

func (m *mockPolicyStore) retainNewest(orgID, subjectHash, keepJTI string, keep int) (int, error) {
	if keep < 1 {
		keep = 1
	}
	m.mu.Lock()
	now := time.Now()
	var live []*auth.TokenEntry
	for _, e := range m.tokens[scopedTokenKey(orgID, subjectHash)] {
		if e.Revoked || !e.ExpiresAt.After(now) {
			continue
		}
		live = append(live, e)
	}
	sort.SliceStable(live, func(i, j int) bool {
		if live[i].IssuedAt.Equal(live[j].IssuedAt) {
			return live[i].JTI > live[j].JTI
		}
		return live[i].IssuedAt.After(live[j].IssuedAt)
	})
	liveIDs := make([]string, len(live))
	for i, e := range live {
		liveIDs[i] = e.JTI
	}
	keepers := store.KeepNewestJTIs(liveIDs, keepJTI, keep)
	count := 0
	for _, e := range live {
		if _, ok := keepers[e.JTI]; ok {
			continue
		}
		e.Revoked = true
		count++
	}
	reg := m.registry
	m.mu.Unlock()
	if reg != nil {
		reg.mu.Lock()
		for _, e := range reg.tokens {
			if e.SubjectHash != subjectHash || e.Revoked {
				continue
			}
			if !e.ExpiresAt.After(now) {
				continue
			}
			if _, ok := keepers[e.JTI]; ok {
				continue
			}
			e.Revoked = true
			count++
		}
		reg.mu.Unlock()
	}
	return count, nil
}

func (m *mockPolicyStore) revokeSubject(orgID, subjectHash, keepJTI string) (int, error) {
	m.mu.Lock()
	if m.revokeErr != nil {
		err := m.revokeErr
		m.mu.Unlock()
		return 0, err
	}
	count := 0
	for _, e := range m.tokens[scopedTokenKey(orgID, subjectHash)] {
		if !e.Revoked && e.JTI != keepJTI {
			e.Revoked = true
			count++
		}
	}
	reg := m.registry
	m.mu.Unlock()
	if reg != nil {
		reg.mu.Lock()
		for _, e := range reg.tokens {
			if e.SubjectHash == subjectHash && e.JTI != keepJTI && !e.Revoked {
				e.Revoked = true
				count++
			}
		}
		reg.mu.Unlock()
	}
	return count, nil
}

func linkMachineSessionStores(registry *mockTokenRegistry, policy *mockPolicyStore, orgID string) {
	registry.policy = policy
	registry.policyOrg = orgID
	policy.registry = registry
}

type mockAuditStore struct {
	mu      sync.Mutex
	actions []string
}

func (m *mockAuditStore) GetLatestEntryHash(_ context.Context, _ string) (string, error) {
	return audit.GenesisHash, nil
}
func (m *mockAuditStore) InsertEntry(_ context.Context, entry *audit.AuditEntry) error {
	if m == nil || entry == nil {
		return nil
	}
	m.mu.Lock()
	m.actions = append(m.actions, entry.Action)
	m.mu.Unlock()
	return nil
}
func (m *mockAuditStore) recordedActions() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.actions...)
}
func (m *mockAuditStore) GetEntries(_ context.Context, _ string, _, _ int) ([]*audit.AuditEntry, error) {
	return nil, nil
}
func (m *mockAuditStore) VerifyChain(_ context.Context, _ string) (bool, error) { return true, nil }

// --- Helpers ---

func mintTestSession(t *testing.T, svc *SessionService, key *ecdsa.PrivateKey, certPEM, serialHex string, scopes []string) *CreateSessionResponse {
	t.Helper()
	nonce, sig := signIssuedChallenge(t, svc, key, serialHex)
	resp, err := svc.CreateSessionByCert(context.Background(), &CreateSessionByCertRequest{
		CertPEM:     certPEM,
		SignedNonce: sig,
		Nonce:       nonce,
		Scopes:      scopes,
	})
	if err != nil {
		t.Fatalf("CreateSessionByCert: %v", err)
	}
	return resp
}

func TestClaimBootstrapSessionDoesNotStorePlaintext(t *testing.T) {
	svc, registry, _, _ := setupTestSessionService(t)
	holder := keys.NewRootKeyHolder()
	if err := holder.Load("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"); err != nil {
		t.Fatal(err)
	}
	svc.SetOrgKeyManager(keys.NewOrgKeyManager(holder))
	token, claimed, err := svc.ClaimBootstrapSession(context.Background(), "member-1", "org-1", "admin", "abc123")
	if err != nil || !claimed || token == "" {
		t.Fatalf("claim claimed=%v token=%q err=%v", claimed, token, err)
	}
	if bytes.Contains(registry.sealed, []byte(token)) {
		t.Fatal("bootstrap session was stored as plaintext")
	}
	recovered, serial, found, err := svc.RecoverBootstrapSession(context.Background(), "org-1")
	if err != nil || !found || recovered != token || serial != "abc123" {
		t.Fatalf("recover token match=%v serial=%q found=%v err=%v", recovered == token, serial, found, err)
	}
}

func TestRecoverBootstrapSessionReplacesExpiredToken(t *testing.T) {
	svc, registry, certStore, _ := setupTestSessionService(t)
	attachBootstrapKey(t, svc)
	storeActiveBootstrapCert(t, certStore, "org-1", "abc123")
	token, claimed, err := svc.ClaimBootstrapSession(context.Background(), "member-1", "org-1", "admin", "abc123")
	if err != nil || !claimed {
		t.Fatalf("claim claimed=%v err=%v", claimed, err)
	}
	oldJTI := jwtID(t, token)
	registry.mu.Lock()
	registry.tokens[oldJTI].ExpiresAt = time.Now().Add(-time.Minute)
	registry.mu.Unlock()

	recovered, serial, found, err := svc.RecoverBootstrapSession(context.Background(), "org-1")
	if err != nil || !found || recovered == token || serial != "abc123" {
		t.Fatalf("recover match=%v serial=%q found=%v err=%v", recovered == token, serial, found, err)
	}
	registry.mu.RLock()
	revoked := registry.tokens[oldJTI].Revoked
	registry.mu.RUnlock()
	if !revoked {
		t.Fatal("expired bootstrap jti was not revoked")
	}
	again, againSerial, againFound, err := svc.RecoverBootstrapSession(context.Background(), "org-1")
	if err != nil || !againFound || again != recovered || againSerial != "abc123" {
		t.Fatalf("second recover match=%v serial=%q found=%v err=%v", again == recovered, againSerial, againFound, err)
	}
}

func TestRecoverBootstrapSessionCapsLifetimeAtCertificate(t *testing.T) {
	svc, registry, certStore, _ := setupTestSessionService(t)
	attachBootstrapKey(t, svc)
	storeActiveBootstrapCert(t, certStore, "org-1", "abc123")
	certExpiry := time.Now().Add(2 * time.Minute).UTC().Truncate(time.Second)
	certStore.mu.Lock()
	certStore.certs["abc123"].ExpiresAt = certExpiry
	certStore.mu.Unlock()
	token, claimed, err := svc.ClaimBootstrapSession(context.Background(), "member-1", "org-1", "admin", "abc123")
	if err != nil || !claimed {
		t.Fatalf("claim claimed=%v err=%v", claimed, err)
	}
	oldJTI := jwtID(t, token)
	registry.mu.Lock()
	registry.tokens[oldJTI].ExpiresAt = time.Now().Add(-time.Minute)
	registry.mu.Unlock()

	recovered, _, found, err := svc.RecoverBootstrapSession(context.Background(), "org-1")
	if err != nil || !found {
		t.Fatalf("recover found=%v err=%v", found, err)
	}
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(recovered, claims); err != nil {
		t.Fatal(err)
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		t.Fatal(err)
	}
	if exp.After(certExpiry) {
		t.Fatalf("session exp %s is after certificate exp %s", exp, certExpiry)
	}
}

func TestRecoverBootstrapSessionDoesNotReplaceExpiredCert(t *testing.T) {
	svc, registry, certStore, _ := setupTestSessionService(t)
	attachBootstrapKey(t, svc)
	storeActiveBootstrapCert(t, certStore, "org-1", "abc123")
	token, claimed, err := svc.ClaimBootstrapSession(context.Background(), "member-1", "org-1", "admin", "abc123")
	if err != nil || !claimed {
		t.Fatalf("claim claimed=%v err=%v", claimed, err)
	}
	oldJTI := jwtID(t, token)
	registry.mu.Lock()
	registry.tokens[oldJTI].ExpiresAt = time.Now().Add(-time.Minute)
	registry.mu.Unlock()
	certStore.mu.Lock()
	certStore.certs["abc123"].ExpiresAt = time.Now().Add(-time.Minute)
	certStore.mu.Unlock()

	_, _, found, err := svc.RecoverBootstrapSession(context.Background(), "org-1")
	var domain *DomainError
	if !errors.As(err, &domain) || domain.Kind != ErrorFailedPrecondition || found {
		t.Fatalf("recover found=%v err=%v", found, err)
	}
	registry.mu.RLock()
	revoked := registry.tokens[oldJTI].Revoked
	registry.mu.RUnlock()
	if revoked {
		t.Fatal("expired certificate revoked the existing session")
	}
}

func TestRecoverBootstrapSessionConcurrentReplacement(t *testing.T) {
	svc, registry, certStore, _ := setupTestSessionService(t)
	attachBootstrapKey(t, svc)
	storeActiveBootstrapCert(t, certStore, "org-1", "abc123")
	token, claimed, err := svc.ClaimBootstrapSession(context.Background(), "member-1", "org-1", "admin", "abc123")
	if err != nil || !claimed {
		t.Fatalf("claim claimed=%v err=%v", claimed, err)
	}
	oldJTI := jwtID(t, token)
	registry.mu.Lock()
	registry.tokens[oldJTI].ExpiresAt = time.Now().Add(-time.Minute)
	registry.mu.Unlock()

	const n = 8
	tokens := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			recovered, _, _, recErr := svc.RecoverBootstrapSession(context.Background(), "org-1")
			tokens[i] = recovered
			errs[i] = recErr
		}(i)
	}
	close(start)
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil || tokens[i] == "" || tokens[i] != tokens[0] {
			t.Fatalf("caller %d token match=%v err=%v", i, tokens[i] == tokens[0], errs[i])
		}
	}
	live := 0
	registry.mu.RLock()
	for _, entry := range registry.tokens {
		if !entry.Revoked {
			live++
		}
	}
	registry.mu.RUnlock()
	if live != 1 {
		t.Fatalf("live bootstrap tokens = %d, want 1", live)
	}
}

func TestRecoverBootstrapSessionDoesNotReplaceInactiveCert(t *testing.T) {
	svc, registry, certStore, _ := setupTestSessionService(t)
	attachBootstrapKey(t, svc)
	storeActiveBootstrapCert(t, certStore, "org-1", "abc123")
	token, claimed, err := svc.ClaimBootstrapSession(context.Background(), "member-1", "org-1", "admin", "abc123")
	if err != nil || !claimed {
		t.Fatalf("claim claimed=%v err=%v", claimed, err)
	}
	oldJTI := jwtID(t, token)
	registry.mu.Lock()
	registry.tokens[oldJTI].ExpiresAt = time.Now().Add(-time.Minute)
	registry.mu.Unlock()
	certStore.mu.Lock()
	certStore.certs["abc123"].Status = "revoked"
	certStore.mu.Unlock()

	_, _, found, err := svc.RecoverBootstrapSession(context.Background(), "org-1")
	var domain *DomainError
	if !errors.As(err, &domain) || domain.Kind != ErrorFailedPrecondition || found {
		t.Fatalf("recover found=%v err=%v", found, err)
	}
	registry.mu.RLock()
	revoked := registry.tokens[oldJTI].Revoked
	registry.mu.RUnlock()
	if revoked {
		t.Fatal("inactive certificate revoked the existing session")
	}
}

func attachBootstrapKey(t *testing.T, svc *SessionService) {
	t.Helper()
	holder := keys.NewRootKeyHolder()
	if err := holder.Load("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"); err != nil {
		t.Fatal(err)
	}
	svc.SetOrgKeyManager(keys.NewOrgKeyManager(holder))
}

func storeActiveBootstrapCert(t *testing.T, certStore *mockCertStore, orgID, serial string) {
	t.Helper()
	if err := certStore.StoreCertificate(context.Background(), &pkistore.CertRecord{
		SerialNumber: serial,
		CertType:     "member",
		OrgID:        orgID,
		Status:       "active",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

func jwtID(t *testing.T, token string) string {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		t.Fatal(err)
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		t.Fatal("token has no jti")
	}
	return jti
}

func jwtSubject(t *testing.T, token string) string {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		t.Fatal(err)
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		t.Fatal("token has no sub")
	}
	return sub
}

func jwtExpUnix(t *testing.T, token string) int64 {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		t.Fatal(err)
	}
	exp, ok := claims["exp"].(float64)
	if !ok {
		t.Fatalf("token exp = %T", claims["exp"])
	}
	return int64(exp)
}

func machineServicePrincipal(orgID, certSerial string) context.Context {
	return authn.WithPrincipal(context.Background(), authn.Principal{
		TenantID:   orgID,
		ActorID:    "bootstrap-admin-" + orgID,
		Role:       "admin",
		Kind:       authn.KindService,
		CertSerial: certSerial,
		Scopes:     []string{"vault:read", "vault:write", "vault:delete", "pki:issue"},
	})
}

func TestIssueBootstrapSession_AdminRole(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	if err := certStore.StoreCertificate(context.Background(), &pkistore.CertRecord{
		SerialNumber: "abc123",
		CertType:     "member",
		OrgID:        "org-1",
		Status:       "active",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	token, err := svc.IssueBootstrapSession(context.Background(), "member-1", "org-1", "admin", "abc123")
	if err != nil {
		t.Fatalf("IssueBootstrapSession: %v", err)
	}
	resp, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: token})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if !resp.Valid || resp.Role != "admin" || resp.OrgID != "org-1" || resp.MemberID != "member-1" || resp.CertSerial != "abc123" {
		t.Fatalf("session = %+v", resp)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"kind":"service"`) {
		t.Fatalf("bootstrap session is not a service principal: %s", payload)
	}
	for _, scope := range []string{"vault:read", "vault:write", "pki:issue"} {
		if !HasScope(resp, scope) {
			t.Fatalf("missing scope %s in %v", scope, resp.Scopes)
		}
	}
}

func storeActiveMemberCert(t *testing.T, certStore *mockCertStore, orgID, serial string) {
	t.Helper()
	if err := certStore.StoreCertificate(context.Background(), &pkistore.CertRecord{
		SerialNumber: serial,
		CertType:     "member",
		OrgID:        orgID,
		Status:       "active",
		ExpiresAt:    time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestIssueMachineSession_KindAndAppBinding(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org-1", "abc123")
	resp, err := svc.IssueMachineSession(context.Background(), "workload:org-1:flagsmith-server-key", "org-1", "abc123", "flagsmith-server-key", "", []string{"vault:read", "pki:issue", "vault:write"})
	if err != nil {
		t.Fatalf("IssueMachineSession: %v", err)
	}
	validated, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: resp.SessionToken})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if !validated.Valid || validated.Role != "machine" || validated.OrgID != "org-1" {
		t.Fatalf("session = %+v", validated)
	}
	if HasScope(validated, "pki:issue") {
		t.Fatalf("machine session kept an admin scope: %v", validated.Scopes)
	}
	if !HasScope(validated, "vault:read") || !HasScope(validated, "vault:write") {
		t.Fatalf("scopes = %v", validated.Scopes)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(resp.SessionToken, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	body := string(payload)
	if !strings.Contains(body, `"kind":"machine"`) || !strings.Contains(body, `"app":"flagsmith-server-key"`) {
		t.Fatalf("machine session claims = %s", payload)
	}
}

func TestIssueMachineSessionForCaller_ServicePrincipal(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org-1", "abc123")
	ctx := machineServicePrincipal("org-1", "abc123")
	resp, err := svc.IssueMachineSessionForCaller(ctx, "flagsmith-server-key", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("IssueMachineSessionForCaller: %v", err)
	}
	validated, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: resp.SessionToken})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if !validated.Valid || validated.MemberID != machineSessionSubject("org-1", "flagsmith-server-key", "") || validated.CertSerial != "abc123" {
		t.Fatalf("session = %+v", validated)
	}
	if HasScope(validated, "pki:issue") || HasScope(validated, "vault:write") || !HasScope(validated, "vault:read") {
		t.Fatalf("scopes = %v", validated.Scopes)
	}
}

func TestIssueMachineSessionForCaller_EnvSyncDecryptShape(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org-1", "abc123")
	ctx := machineServicePrincipal("org-1", "abc123")
	resp, err := svc.IssueMachineSessionForCaller(ctx, "flagsmith-server-key", "", nil)
	if err != nil {
		t.Fatalf("IssueMachineSessionForCaller: %v", err)
	}
	validated, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: resp.SessionToken})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if !validated.Valid || validated.MemberID != machineSessionSubject("org-1", "flagsmith-server-key", "") {
		t.Fatalf("session = %+v", validated)
	}
	if len(validated.Scopes) != 1 || validated.Scopes[0] != "vault:read" {
		t.Fatalf("scopes = %v, want [vault:read]", validated.Scopes)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(resp.SessionToken, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	body := string(payload)
	if strings.Contains(body, `"env":`) && !strings.Contains(body, `"env":""`) {
		t.Fatalf("envsync decrypt token must not carry a non-empty env claim: %s", payload)
	}
}

func TestIssueMachineSessionForCaller_RejectsMutationScopes(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org-1", "abc123")
	ctx := machineServicePrincipal("org-1", "abc123")
	for _, scopes := range [][]string{
		{"vault:delete"},
		{"pki:issue"},
		{"vault:read", "vault:delete"},
		{"vault:write", "vault:delete"},
	} {
		if _, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", scopes); err == nil {
			t.Fatalf("mutation scopes %v were accepted", scopes)
		} else {
			assertErrorKind(t, err, ErrorInvalidArgument)
		}
	}
	if _, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "prod", []string{"vault:write"}); err == nil {
		t.Fatal("env-bound vault:write was accepted")
	} else {
		assertErrorKind(t, err, ErrorInvalidArgument)
	}
	resp, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("read scope: %v", err)
	}
	validated, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: resp.SessionToken})
	if err != nil {
		t.Fatal(err)
	}
	if !HasScope(validated, "vault:read") || HasScope(validated, "vault:write") || HasScope(validated, "vault:delete") {
		t.Fatalf("scopes = %v", validated.Scopes)
	}
}

func TestIssueMachineSessionForCaller_AllowsAppScopedWrite(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org-1", "abc123")
	ctx := machineServicePrincipal("org-1", "abc123")
	resp, err := svc.IssueMachineSessionForCaller(ctx, "cert-id", "", []string{"vault:write"})
	if err != nil {
		t.Fatalf("IssueMachineSessionForCaller: %v", err)
	}
	validated, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: resp.SessionToken})
	if err != nil {
		t.Fatal(err)
	}
	if !HasScope(validated, "vault:write") || HasScope(validated, "vault:delete") || HasScope(validated, "pki:issue") {
		t.Fatalf("scopes = %v", validated.Scopes)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(resp.SessionToken, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	body := string(payload)
	if !strings.Contains(body, `"kind":"machine"`) || !strings.Contains(body, `"app":"cert-id"`) {
		t.Fatalf("claims = %s", payload)
	}
	if strings.Contains(body, `"env":`) && !strings.Contains(body, `"env":""`) {
		t.Fatalf("write token must not carry a non-empty env claim: %s", payload)
	}
}

func TestIssueMachineSessionForCaller_BackingCertificate(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		svc, _, certStore, _ := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		certStore.certs["abc123"].ExpiresAt = time.Now().Add(-time.Minute)
		if _, err := svc.IssueMachineSessionForCaller(machineServicePrincipal("org-1", "abc123"), "app-1", "", []string{"vault:read"}); err == nil {
			t.Fatal("expired backing certificate issued a machine session")
		} else {
			assertErrorKind(t, err, ErrorUnauthenticated)
		}
	})
	t.Run("inactive", func(t *testing.T) {
		svc, _, certStore, _ := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		certStore.certs["abc123"].Status = "revoked"
		if _, err := svc.IssueMachineSessionForCaller(machineServicePrincipal("org-1", "abc123"), "app-1", "", []string{"vault:read"}); err == nil {
			t.Fatal("inactive backing certificate issued a machine session")
		} else {
			assertErrorKind(t, err, ErrorUnauthenticated)
		}
	})
	t.Run("missing", func(t *testing.T) {
		svc, _, _, _ := setupTestSessionService(t)
		if _, err := svc.IssueMachineSessionForCaller(machineServicePrincipal("org-1", "abc123"), "app-1", "", []string{"vault:read"}); err == nil {
			t.Fatal("missing backing certificate issued a machine session")
		} else {
			assertErrorKind(t, err, ErrorUnauthenticated)
		}
	})
	t.Run("caps_ttl", func(t *testing.T) {
		svc, _, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		certExpiry := time.Now().Add(2 * time.Minute).UTC().Truncate(time.Second)
		certStore.certs["abc123"].ExpiresAt = certExpiry
		policyStore.mu.Lock()
		policyStore.policies["org-1"] = &store.OrgSecurityPolicy{
			OrgID:              "org-1",
			SessionDurationSec: 3600,
			MaxSessionTokens:   10,
		}
		policyStore.mu.Unlock()
		resp, err := svc.IssueMachineSessionForCaller(machineServicePrincipal("org-1", "abc123"), "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("IssueMachineSessionForCaller: %v", err)
		}
		if resp.ExpiresAt.After(certExpiry) {
			t.Fatalf("session exp %s is after certificate exp %s", resp.ExpiresAt, certExpiry)
		}
	})
	t.Run("rejects_cert_expiring_later_in_current_second", func(t *testing.T) {
		svc, registry, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		linkMachineSessionStores(registry, policyStore, "org-1")
		ctx := machineServicePrincipal("org-1", "abc123")
		first, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("first issue: %v", err)
		}
		for {
			now := time.Now()
			if now.Sub(now.Truncate(time.Second)) < 400*time.Millisecond {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		certStore.certs["abc123"].ExpiresAt = time.Now().Add(200 * time.Millisecond)
		if _, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"}); err == nil {
			t.Fatal("cert expiring later in the current second issued a machine session")
		} else {
			assertErrorKind(t, err, ErrorUnauthenticated)
		}
		// Inspect Revoked directly: ValidateSession also rejects when the
		// shortened backing certificate has already expired.
		jti := jwtID(t, first.SessionToken)
		registry.mu.RLock()
		entry, ok := registry.tokens[jti]
		revoked := ok && entry.Revoked
		registry.mu.RUnlock()
		if !ok {
			t.Fatal("failed current-second mint removed the existing live token")
		}
		if revoked {
			t.Fatal("failed current-second mint revoked the existing live token")
		}
	})
	t.Run("stores_whole_second_capped_expiry", func(t *testing.T) {
		svc, _, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		certExpiry := time.Now().Add(2 * time.Minute).Add(350 * time.Millisecond)
		certStore.certs["abc123"].ExpiresAt = certExpiry
		policyStore.mu.Lock()
		policyStore.policies["org-1"] = &store.OrgSecurityPolicy{
			OrgID:              "org-1",
			SessionDurationSec: 3600,
			MaxSessionTokens:   10,
		}
		policyStore.mu.Unlock()
		resp, err := svc.IssueMachineSessionForCaller(machineServicePrincipal("org-1", "abc123"), "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("IssueMachineSessionForCaller: %v", err)
		}
		want := certExpiry.Truncate(time.Second)
		if !resp.ExpiresAt.Equal(want) {
			t.Fatalf("ExpiresAt = %s, want truncated %s", resp.ExpiresAt, want)
		}
		if got := jwtExpUnix(t, resp.SessionToken); got != want.Unix() {
			t.Fatalf("jwt exp = %d, want %d", got, want.Unix())
		}
	})
	t.Run("stores_whole_second_ttl_expiry", func(t *testing.T) {
		svc, registry, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		certStore.certs["abc123"].ExpiresAt = time.Now().Add(24 * time.Hour)
		policyStore.mu.Lock()
		policyStore.policies["org-1"] = &store.OrgSecurityPolicy{
			OrgID:              "org-1",
			SessionDurationSec: 3600,
			MaxSessionTokens:   10,
		}
		policyStore.mu.Unlock()
		resp, err := svc.IssueMachineSessionForCaller(machineServicePrincipal("org-1", "abc123"), "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("IssueMachineSessionForCaller: %v", err)
		}
		if !resp.ExpiresAt.Equal(resp.ExpiresAt.Truncate(time.Second)) {
			t.Fatalf("ExpiresAt = %s, want whole second", resp.ExpiresAt)
		}
		if got := jwtExpUnix(t, resp.SessionToken); got != resp.ExpiresAt.Unix() {
			t.Fatalf("jwt exp = %d, want %d", got, resp.ExpiresAt.Unix())
		}
		jti := jwtID(t, resp.SessionToken)
		registry.mu.RLock()
		entry := registry.tokens[jti]
		registry.mu.RUnlock()
		if entry == nil {
			t.Fatal("token was not stored")
		}
		if !entry.ExpiresAt.Equal(resp.ExpiresAt) {
			t.Fatalf("stored ExpiresAt = %s, want %s", entry.ExpiresAt, resp.ExpiresAt)
		}
		ttlExpiry := time.Now().Add(3600 * time.Second)
		if resp.ExpiresAt.After(ttlExpiry) {
			t.Fatalf("ExpiresAt %s is after TTL-derived %s; cert cap should not apply", resp.ExpiresAt, ttlExpiry)
		}
	})
}

func TestIssueMachineSessionForCaller_SubjectIncludesEnv(t *testing.T) {
	svc, registry, certStore, policyStore := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org-1", "abc123")
	linkMachineSessionStores(registry, policyStore, "org-1")
	ctx := machineServicePrincipal("org-1", "abc123")
	envA, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "env-a", []string{"vault:read"})
	if err != nil {
		t.Fatalf("env-a: %v", err)
	}
	envB, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "env-b", []string{"vault:read"})
	if err != nil {
		t.Fatalf("env-b: %v", err)
	}
	appOnly, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("app-only: %v", err)
	}
	if got, want := jwtSubject(t, envA.SessionToken), machineSessionSubject("org-1", "app-1", "env-a"); got != want {
		t.Fatalf("env-a subject = %q, want %q", got, want)
	}
	if got, want := jwtSubject(t, envB.SessionToken), machineSessionSubject("org-1", "app-1", "env-b"); got != want {
		t.Fatalf("env-b subject = %q, want %q", got, want)
	}
	if got, want := jwtSubject(t, appOnly.SessionToken), machineSessionSubject("org-1", "app-1", ""); got != want {
		t.Fatalf("app-only subject = %q, want %q", got, want)
	}
	for name, token := range map[string]string{
		"env-a":    envA.SessionToken,
		"env-b":    envB.SessionToken,
		"app-only": appOnly.SessionToken,
	} {
		validated, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: token})
		if err != nil {
			t.Fatalf("%s validate: %v", name, err)
		}
		if !validated.Valid {
			t.Fatalf("%s token was revoked by a later issue", name)
		}
	}
}

func TestIssueMachineSessionForCaller_SafeReplacement(t *testing.T) {
	t.Run("failed_mint_preserves_existing", func(t *testing.T) {
		svc, registry, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		linkMachineSessionStores(registry, policyStore, "org-1")
		ctx := machineServicePrincipal("org-1", "abc123")
		first, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("first issue: %v", err)
		}
		registry.mu.Lock()
		registry.storeErr = errors.New("store failed")
		registry.mu.Unlock()
		if _, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"}); err == nil {
			t.Fatal("failed mint was reported as success")
		}
		validated, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: first.SessionToken})
		if err != nil {
			t.Fatal(err)
		}
		if !validated.Valid {
			t.Fatal("failed mint revoked the existing valid token")
		}
	})
	t.Run("revocation_error_is_propagated", func(t *testing.T) {
		svc, registry, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		linkMachineSessionStores(registry, policyStore, "org-1")
		rec := &mockAuditStore{}
		svc.auditLogger = audit.NewAuditLogger(rec)
		ctx := machineServicePrincipal("org-1", "abc123")
		first, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("first issue: %v", err)
		}
		if got := countAuditAction(rec, "session_created"); got != 1 {
			t.Fatalf("session_created after first issue = %d, want 1", got)
		}
		policyStore.mu.Lock()
		policyStore.revokeErr = errors.New("revoke failed")
		policyStore.mu.Unlock()
		if _, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"}); err == nil {
			t.Fatal("revocation failure was swallowed")
		} else {
			assertErrorKind(t, err, ErrorInternal)
		}
		validated, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: first.SessionToken})
		if err != nil {
			t.Fatal(err)
		}
		if !validated.Valid {
			t.Fatal("revocation failure invalidated the existing token")
		}
		if got := liveRegistryCount(registry); got != 1 {
			t.Fatalf("live tokens after retain failure = %d, want 1 (new token rolled back)", got)
		}
		if got := countAuditAction(rec, "session_created"); got != 1 {
			t.Fatalf("session_created after retain failure = %d, want 1 (rolled-back token not audited)", got)
		}
	})
	t.Run("replacement_succeeds_at_org_session_cap", func(t *testing.T) {
		svc, registry, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		linkMachineSessionStores(registry, policyStore, "org-1")
		policyStore.mu.Lock()
		policyStore.policies["org-1"] = &store.OrgSecurityPolicy{
			OrgID:              "org-1",
			SessionDurationSec: 3600,
			MaxSessionTokens:   1,
		}
		policyStore.mu.Unlock()
		ctx := machineServicePrincipal("org-1", "abc123")
		if _, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"}); err != nil {
			t.Fatalf("first issue: %v", err)
		}
		if _, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"}); err != nil {
			t.Fatalf("second issue at org cap: %v", err)
		}
	})
}

func TestIssueMachineSessionForCaller_BoundedConcurrentSessions(t *testing.T) {
	t.Run("two_issuances_remain_valid", func(t *testing.T) {
		svc, registry, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		linkMachineSessionStores(registry, policyStore, "org-1")
		ctx := machineServicePrincipal("org-1", "abc123")
		first, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("first issue: %v", err)
		}
		backdateIssuedAt(t, registry, first.SessionToken, 2*time.Second)
		second, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("second issue: %v", err)
		}
		if !machineSessionValid(t, svc, first.SessionToken) {
			t.Fatal("first token was revoked under the concurrent cap")
		}
		if !machineSessionValid(t, svc, second.SessionToken) {
			t.Fatal("second token is not valid")
		}
		if got := liveRegistryCount(registry); got != 2 {
			t.Fatalf("live tokens = %d, want 2", got)
		}
	})
	t.Run("third_issuance_revokes_oldest", func(t *testing.T) {
		svc, registry, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		linkMachineSessionStores(registry, policyStore, "org-1")
		ctx := machineServicePrincipal("org-1", "abc123")
		first, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("first issue: %v", err)
		}
		backdateIssuedAt(t, registry, first.SessionToken, 4*time.Second)
		second, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("second issue: %v", err)
		}
		backdateIssuedAt(t, registry, second.SessionToken, 2*time.Second)
		third, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("third issue: %v", err)
		}
		if machineSessionValid(t, svc, first.SessionToken) {
			t.Fatal("oldest token remained valid beyond the concurrent cap")
		}
		if !machineSessionValid(t, svc, second.SessionToken) {
			t.Fatal("second token was revoked")
		}
		if !machineSessionValid(t, svc, third.SessionToken) {
			t.Fatal("newest token is not valid")
		}
		if got := liveRegistryCount(registry); got != 2 {
			t.Fatalf("live tokens = %d, want 2", got)
		}
	})
	t.Run("failed_persistence_does_not_revoke", func(t *testing.T) {
		svc, registry, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		linkMachineSessionStores(registry, policyStore, "org-1")
		ctx := machineServicePrincipal("org-1", "abc123")
		first, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("first issue: %v", err)
		}
		backdateIssuedAt(t, registry, first.SessionToken, 2*time.Second)
		second, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("second issue: %v", err)
		}
		registry.mu.Lock()
		registry.storeErr = errors.New("store failed")
		registry.mu.Unlock()
		if _, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"}); err == nil {
			t.Fatal("failed mint was reported as success")
		}
		if !machineSessionValid(t, svc, first.SessionToken) {
			t.Fatal("failed mint revoked the first token")
		}
		if !machineSessionValid(t, svc, second.SessionToken) {
			t.Fatal("failed mint revoked the second token")
		}
	})
}

func TestMachineSessionSubject_NoDelimiterCollision(t *testing.T) {
	a := machineSessionSubject("org", "app", "prod")
	b := machineSessionSubject("org", "app:prod", "")
	if a == b {
		t.Fatalf("subjects collided: %q", a)
	}
	if a == legacyMachineSessionSubject("org", "app", "prod") {
		t.Fatal("length-prefixed encoding matched the legacy delimiter encoding")
	}
	if !strings.HasPrefix(a, machineSessionSubjectPrefix) {
		t.Fatalf("new subject %q missing prefix %q", a, machineSessionSubjectPrefix)
	}
	if strings.HasPrefix(machineSessionSubjectPrefix, "workload:") {
		t.Fatal("new prefix must not start with the legacy workload: namespace")
	}
	if strings.HasPrefix(legacyMachineSessionSubject("org", "app", "prod"), machineSessionSubjectPrefix) {
		t.Fatal("a legacy subject starts with the new prefix")
	}
	envsync := machineSessionSubject("org-1", "flagsmith-server-key", "")
	if !strings.HasSuffix(envsync, "20:flagsmith-server-key:0:") {
		t.Fatalf("EnvSync #373 subject = %q, want suffix %q", envsync, "20:flagsmith-server-key:0:")
	}
	intermediate := intermediateHeadMachineSessionSubject("1", "app", "")
	foreignLegacy := legacyMachineSessionSubject("1", "1:3:app:0:", "")
	if intermediate != foreignLegacy {
		t.Fatalf("981d7d14 encoding %q should equal foreign legacy %q", intermediate, foreignLegacy)
	}
	if machineSessionSubject("1", "app", "") == foreignLegacy {
		t.Fatalf("new encoding still collides with foreign legacy %q", foreignLegacy)
	}
	appOnly := auth.HashSubject(legacyMachineSessionSubject("org", "app", ""))
	envQualified := auth.HashSubject(legacyMachineSessionSubject("org", "app", "prod"))
	foreignAppOnly := auth.HashSubject(legacyMachineSessionSubject("org", "app:prod", ""))
	if envQualified != foreignAppOnly {
		t.Fatal("expected released encodings to collide for app/prod vs app:prod")
	}
	hashes := legacyMachineSessionSubjectHashes("org", "app", "prod")
	if len(hashes) != 1 || hashes[0] != appOnly {
		t.Fatalf("env-bound legacy hashes = %v, want only app-only %s", hashes, appOnly)
	}
	for _, h := range hashes {
		if h == envQualified {
			t.Fatal("env-qualified legacy hash must not be retired; it collides with another app")
		}
	}
	if hashes := legacyMachineSessionSubjectHashes("org", "flagsmith-server-key", ""); len(hashes) != 1 {
		t.Fatalf("app-only legacy hashes = %d, want 1", len(hashes))
	}
}

func TestIssueMachineSessionForCaller_RetiresLegacyAppOnlyOnEnvReissue(t *testing.T) {
	svc, registry, certStore, policyStore := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org-1", "abc123")
	linkMachineSessionStores(registry, policyStore, "org-1")
	ctx := context.Background()

	legacyApp1, err := svc.IssueMachineSession(ctx, legacyMachineSessionSubject("org-1", "app-1", ""), "org-1", "abc123", "app-1", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("legacy app-1: %v", err)
	}
	legacyApp2, err := svc.IssueMachineSession(ctx, legacyMachineSessionSubject("org-1", "app-2", ""), "org-1", "abc123", "app-2", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("legacy app-2: %v", err)
	}
	legacyEnv, err := svc.IssueMachineSession(ctx, legacyMachineSessionSubject("org-1", "app-1", "env-a"), "org-1", "abc123", "app-1", "env-a", []string{"vault:read"})
	if err != nil {
		t.Fatalf("legacy env-bound: %v", err)
	}

	caller := machineServicePrincipal("org-1", "abc123")
	issued, err := svc.IssueMachineSessionForCaller(caller, "app-1", "env-a", []string{"vault:read"})
	if err != nil {
		t.Fatalf("env-bound reissue: %v", err)
	}
	if machineSessionValid(t, svc, legacyApp1.SessionToken) {
		t.Fatal("pre-upgrade app-only token for app-1 remained live after env-bound reissue")
	}
	if !machineSessionValid(t, svc, legacyEnv.SessionToken) {
		t.Fatal("env-qualified legacy token was auto-retired; that encoding collides with another app")
	}
	if !machineSessionValid(t, svc, legacyApp2.SessionToken) {
		t.Fatal("unrelated app-2 legacy token was revoked")
	}
	if !machineSessionValid(t, svc, issued.SessionToken) {
		t.Fatal("new env-bound token is not valid")
	}

	appOnly, err := svc.IssueMachineSessionForCaller(caller, "app-1", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("new app-only: %v", err)
	}
	envBound, err := svc.IssueMachineSessionForCaller(caller, "app-1", "env-a", []string{"vault:read"})
	if err != nil {
		t.Fatalf("second env-bound: %v", err)
	}
	if !machineSessionValid(t, svc, appOnly.SessionToken) {
		t.Fatal("new-encoding app-only token was revoked by env-bound reissue")
	}
	if !machineSessionValid(t, svc, envBound.SessionToken) {
		t.Fatal("new env-bound token is not valid after second issue")
	}
}

func TestIssueMachineSessionForCaller_DoesNotRetireForeignAppOnlyLegacy(t *testing.T) {
	svc, registry, certStore, policyStore := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org", "abc123")
	linkMachineSessionStores(registry, policyStore, "org")
	ctx := context.Background()

	foreign, err := svc.IssueMachineSession(ctx, legacyMachineSessionSubject("org", "app:prod", ""), "org", "abc123", "app:prod", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("foreign app-only: %v", err)
	}
	ownAppOnly, err := svc.IssueMachineSession(ctx, legacyMachineSessionSubject("org", "app", ""), "org", "abc123", "app", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("own app-only: %v", err)
	}

	issued, err := svc.IssueMachineSessionForCaller(machineServicePrincipal("org", "abc123"), "app", "prod", []string{"vault:read"})
	if err != nil {
		t.Fatalf("env-bound reissue: %v", err)
	}
	if !machineSessionValid(t, svc, foreign.SessionToken) {
		t.Fatal("pre-upgrade app-only token for app \"app:prod\" was revoked by issuing app \"app\" env \"prod\"")
	}
	if machineSessionValid(t, svc, ownAppOnly.SessionToken) {
		t.Fatal("same app's legacy app-only token remained live")
	}
	if !machineSessionValid(t, svc, issued.SessionToken) {
		t.Fatal("new env-bound token is not valid")
	}
}

func intermediateHeadMachineSessionSubject(orgID, appID, envID string) string {
	return "workload:" + encodeSubjectPart(orgID) + ":" + encodeSubjectPart(appID) + ":" + encodeSubjectPart(envID)
}

func TestIssueMachineSessionForCaller_NewPrefixDoesNotRevokeForeignLengthPrefixedLegacy(t *testing.T) {
	svc, registry, certStore, policyStore := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "1", "abc123")
	linkMachineSessionStores(registry, policyStore, "1")
	ctx := context.Background()

	foreign, err := svc.IssueMachineSession(ctx, legacyMachineSessionSubject("1", "1:3:app:0:", ""), "1", "abc123", "1:3:app:0:", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("foreign length-prefixed legacy: %v", err)
	}
	ownAppOnly, err := svc.IssueMachineSession(ctx, legacyMachineSessionSubject("1", "app", ""), "1", "abc123", "app", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("own app-only legacy: %v", err)
	}

	issued, err := svc.IssueMachineSessionForCaller(machineServicePrincipal("1", "abc123"), "app", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("reissue: %v", err)
	}
	if got, want := jwtSubject(t, issued.SessionToken), machineSessionSubject("1", "app", ""); got != want {
		t.Fatalf("subject = %q, want %q", got, want)
	}
	if jwtSubject(t, issued.SessionToken) == jwtSubject(t, foreign.SessionToken) {
		t.Fatal("new subject reused the foreign app's legacy app-only subject")
	}
	if !machineSessionValid(t, svc, foreign.SessionToken) {
		t.Fatal("issuing org \"1\" app \"app\" revoked the legacy app-only token of app \"1:3:app:0:\"")
	}
	if machineSessionValid(t, svc, ownAppOnly.SessionToken) {
		t.Fatal("this app's released app-only legacy subject was not retired")
	}
	if !machineSessionValid(t, svc, issued.SessionToken) {
		t.Fatal("new token is not valid")
	}

	foreignIssued, err := svc.IssueMachineSessionForCaller(machineServicePrincipal("1", "abc123"), "1:3:app:0:", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("foreign reissue: %v", err)
	}
	if !machineSessionValid(t, svc, issued.SessionToken) {
		t.Fatal("issuing app \"1:3:app:0:\" revoked org \"1\" app \"app\" current token via legacy retirement")
	}
	if !machineSessionValid(t, svc, foreignIssued.SessionToken) {
		t.Fatal("foreign app's new token is not valid")
	}
}

func TestIssueMachineSessionForCaller_DoesNotRetireIntermediateHeadEncoding(t *testing.T) {
	svc, registry, certStore, policyStore := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org-1", "abc123")
	linkMachineSessionStores(registry, policyStore, "org-1")
	ctx := context.Background()

	intermediate, err := svc.IssueMachineSession(ctx, intermediateHeadMachineSessionSubject("org-1", "app-1", ""), "org-1", "abc123", "app-1", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("intermediate head token: %v", err)
	}

	issued, err := svc.IssueMachineSessionForCaller(machineServicePrincipal("org-1", "abc123"), "app-1", "", []string{"vault:read"})
	if err != nil {
		t.Fatalf("reissue: %v", err)
	}
	if !machineSessionValid(t, svc, intermediate.SessionToken) {
		t.Fatal("981d7d14 workload: length-prefixed token was auto-retired; that encoding collides with another app")
	}
	if !machineSessionValid(t, svc, issued.SessionToken) {
		t.Fatal("new token is not valid")
	}
}

func TestIssueMachineSessionForCaller_MaxSessionTokensExemption(t *testing.T) {
	t.Run("max_session_tokens_1_keeps_two", func(t *testing.T) {
		svc, registry, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		linkMachineSessionStores(registry, policyStore, "org-1")
		policyStore.mu.Lock()
		policyStore.policies["org-1"] = &store.OrgSecurityPolicy{
			OrgID:              "org-1",
			SessionDurationSec: 3600,
			MaxSessionTokens:   1,
		}
		policyStore.mu.Unlock()
		ctx := machineServicePrincipal("org-1", "abc123")
		first, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("first issue: %v", err)
		}
		backdateIssuedAt(t, registry, first.SessionToken, 2*time.Second)
		second, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
		if err != nil {
			t.Fatalf("second issue with MaxSessionTokens=1: %v", err)
		}
		if !machineSessionValid(t, svc, first.SessionToken) {
			t.Fatal("first workload token was revoked despite the MaxSessionTokens exemption")
		}
		if !machineSessionValid(t, svc, second.SessionToken) {
			t.Fatal("second workload token is not valid")
		}
		if got := liveRegistryCount(registry); got != 2 {
			t.Fatalf("live tokens = %d, want 2", got)
		}
	})
	t.Run("max_session_tokens_0_disables_issuance", func(t *testing.T) {
		svc, registry, certStore, policyStore := setupTestSessionService(t)
		storeActiveMemberCert(t, certStore, "org-1", "abc123")
		linkMachineSessionStores(registry, policyStore, "org-1")
		policyStore.mu.Lock()
		policyStore.policies["org-1"] = &store.OrgSecurityPolicy{
			OrgID:              "org-1",
			SessionDurationSec: 3600,
			MaxSessionTokens:   0,
		}
		policyStore.mu.Unlock()
		ctx := machineServicePrincipal("org-1", "abc123")
		if _, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"}); err == nil {
			t.Fatal("MaxSessionTokens=0 issued a machine session")
		} else {
			assertErrorKind(t, err, ErrorResourceExhausted)
		}
		if got := liveRegistryCount(registry); got != 0 {
			t.Fatalf("live tokens = %d, want 0", got)
		}
	})
}

func TestIssueMachineSessionForCaller_ConcurrentIssuanceKeepsLiveTokens(t *testing.T) {
	svc, registry, certStore, policyStore := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org-1", "abc123")
	linkMachineSessionStores(registry, policyStore, "org-1")
	ctx := machineServicePrincipal("org-1", "abc123")

	const n = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	type result struct {
		token string
		err   error
	}
	results := make([]result, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			resp, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", []string{"vault:read"})
			if err != nil {
				results[i] = result{err: err}
				return
			}
			results[i] = result{token: resp.SessionToken}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, r := range results {
		if r.err != nil {
			t.Fatalf("issue %d: %v", i, r.err)
		}
		jti := jwtID(t, r.token)
		registry.mu.RLock()
		entry := registry.tokens[jti]
		registry.mu.RUnlock()
		if entry == nil {
			t.Fatalf("issue %d persisted no registry row", i)
		}
	}
	if got := liveRegistryCount(registry); got != maxConcurrentMachineSessions {
		t.Fatalf("live tokens = %d, want %d", got, maxConcurrentMachineSessions)
	}
	for _, e := range snapshotLiveRegistry(registry) {
		if e.Revoked {
			t.Fatal("live snapshot contained a revoked token")
		}
	}
}

func TestMockPolicyStore_ExpiredReplacementLeavesExistingLive(t *testing.T) {
	policy := newMockPolicyStore()
	registry := newMockTokenRegistry()
	linkMachineSessionStores(registry, policy, "org-1")
	now := time.Now()
	current := auth.HashSubject("current")
	legacy := auth.HashSubject("legacy")
	live := &auth.TokenEntry{
		JTI: "live-1", SubjectHash: current, JWTHash: "h1",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	extra := &auth.TokenEntry{
		JTI: "legacy-1", SubjectHash: legacy, JWTHash: "h2",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	policy.addToken("org-1", current, live)
	policy.addToken("org-1", legacy, extra)
	registry.mu.Lock()
	registry.tokens[live.JTI] = live
	registry.tokens[extra.JTI] = extra
	registry.mu.Unlock()

	expired := &auth.TokenEntry{
		JTI: "expired-1", SubjectHash: current, JWTHash: "h3",
		IssuedAt: now, ExpiresAt: now.Add(-time.Second),
	}
	if err := policy.PersistAndRetainMachineSession(context.Background(), "org-1", current, expired, 1, []string{legacy}); err == nil {
		t.Fatal("expired replacement was accepted")
	}
	if live.Revoked {
		t.Fatal("expired replacement revoked the preexisting current-subject token")
	}
	if extra.Revoked {
		t.Fatal("expired replacement revoked the extra-subject token")
	}
	registry.mu.RLock()
	_, stored := registry.tokens["expired-1"]
	registry.mu.RUnlock()
	if stored {
		t.Fatal("expired replacement was stored in the registry")
	}
}

func TestMockKeepNewest_DoesNotKeepRevokedKeepJTI(t *testing.T) {
	policy := newMockPolicyStore()
	now := time.Now()
	orgID := "org-1"
	subject := auth.HashSubject("workload")
	add := func(jti string, issuedAgo time.Duration, revoked bool) {
		policy.addToken(orgID, subject, &auth.TokenEntry{
			JTI:         jti,
			SubjectHash: subject,
			IssuedAt:    now.Add(-issuedAgo),
			ExpiresAt:   now.Add(time.Hour),
			Revoked:     revoked,
		})
	}
	add("A", 3*time.Second, true)
	add("B", 2*time.Second, false)
	add("C", time.Second, false)
	if _, err := policy.RevokeTokensBySubjectKeepNewest(context.Background(), orgID, subject, "A", 2); err != nil {
		t.Fatal(err)
	}
	live := map[string]bool{}
	for _, e := range policy.tokens[scopedTokenKey(orgID, subject)] {
		if !e.Revoked {
			live[e.JTI] = true
		}
	}
	if live["A"] {
		t.Fatal("revoked keepJTI was revived")
	}
	if !live["B"] || !live["C"] {
		t.Fatalf("newer live tokens = %v, want B and C", live)
	}
}

func machineSessionValid(t *testing.T, svc *SessionService, token string) bool {
	t.Helper()
	validated, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: token})
	if err != nil {
		t.Fatal(err)
	}
	return validated.Valid
}

func backdateIssuedAt(t *testing.T, registry *mockTokenRegistry, token string, age time.Duration) {
	t.Helper()
	jti := jwtID(t, token)
	registry.mu.Lock()
	defer registry.mu.Unlock()
	entry, ok := registry.tokens[jti]
	if !ok {
		t.Fatalf("missing token %s", jti)
	}
	entry.IssuedAt = time.Now().Add(-age)
}

func countAuditAction(store *mockAuditStore, action string) int {
	n := 0
	for _, a := range store.recordedActions() {
		if a == action {
			n++
		}
	}
	return n
}

func snapshotLiveRegistry(registry *mockTokenRegistry) []*auth.TokenEntry {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	now := time.Now()
	var live []*auth.TokenEntry
	for _, e := range registry.tokens {
		if !e.Revoked && e.ExpiresAt.After(now) {
			cp := *e
			live = append(live, &cp)
		}
	}
	return live
}

func liveRegistryCount(registry *mockTokenRegistry) int {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	n := 0
	now := time.Now()
	for _, e := range registry.tokens {
		if !e.Revoked && e.ExpiresAt.After(now) {
			n++
		}
	}
	return n
}

func TestIssueMachineSessionForCaller_RejectsMemberAndMachine(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	storeActiveMemberCert(t, certStore, "org-1", "abc123")
	member := authn.WithPrincipal(context.Background(), authn.Principal{
		TenantID:   "org-1",
		ActorID:    "member-1",
		Role:       "admin",
		CertSerial: "abc123",
	})
	if _, err := svc.IssueMachineSessionForCaller(member, "app-1", "", nil); err == nil {
		t.Fatal("member issued a machine session")
	} else {
		assertErrorKind(t, err, ErrorPermissionDenied)
	}
	machine := authn.WithPrincipal(context.Background(), authn.Principal{
		TenantID:   "org-1",
		ActorID:    "workload",
		Kind:       authn.KindMachine,
		AppID:      "app-1",
		CertSerial: "abc123",
	})
	if _, err := svc.IssueMachineSessionForCaller(machine, "app-1", "", nil); err == nil {
		t.Fatal("machine issued a machine session")
	} else {
		assertErrorKind(t, err, ErrorPermissionDenied)
	}
}

func TestIssueMachineSessionForCaller_RequiresAppAndCert(t *testing.T) {
	svc, _, _, _ := setupTestSessionService(t)
	ctx := authn.WithPrincipal(context.Background(), authn.Principal{
		TenantID: "org-1",
		ActorID:  "bootstrap-admin-org-1",
		Kind:     authn.KindService,
	})
	if _, err := svc.IssueMachineSessionForCaller(ctx, "app-1", "", nil); err == nil {
		t.Fatal("service session without cert serial issued a machine session")
	} else {
		assertErrorKind(t, err, ErrorUnauthenticated)
	}
	ctx = authn.WithPrincipal(context.Background(), authn.Principal{
		TenantID:   "org-1",
		ActorID:    "bootstrap-admin-org-1",
		Kind:       authn.KindService,
		CertSerial: "abc123",
	})
	if _, err := svc.IssueMachineSessionForCaller(ctx, "", "", nil); err == nil {
		t.Fatal("empty app_id was accepted")
	} else {
		assertErrorKind(t, err, ErrorInvalidArgument)
	}
}

func setupTestSessionService(t *testing.T) (*SessionService, *mockTokenRegistry, *mockCertStore, *mockPolicyStore) {
	t.Helper()
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	registry := newMockTokenRegistry()
	certStore := newMockCertStore()
	policyStore := newMockPolicyStore()
	registry.policy = policyStore
	policyStore.registry = registry
	auditLogger := audit.NewAuditLogger(&mockAuditStore{})

	svc := NewSessionService(signingKey, "test-issuer", 1*time.Hour, registry, certStore, policyStore, auditLogger, store.NewMemoryChallengeStore())
	return svc, registry, certStore, policyStore
}

func createTestMemberCert(t *testing.T, certStore *mockCertStore) (*ecdsa.PrivateKey, *x509.Certificate, []byte, string) {
	t.Helper()
	return createTestMemberCertFor(t, certStore, "member-001", "alice@example.com", "org-001", "admin")
}

func createTestMemberCertFor(t *testing.T, certStore *mockCertStore, memberID, email, orgID, role string) (*ecdsa.PrivateKey, *x509.Certificate, []byte, string) {
	t.Helper()
	if certStore == nil {
		t.Fatal("cert store is required")
	}

	// Generate a root CA
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate root: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("ParseCertificate root: %v", err)
	}

	// Create org CA
	orgCAKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	orgCATemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Org CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		MaxPathLen:            1,
	}
	orgCADER, err := x509.CreateCertificate(rand.Reader, orgCATemplate, rootCert, &orgCAKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate org CA: %v", err)
	}
	orgCACert, err := x509.ParseCertificate(orgCADER)
	if err != nil {
		t.Fatalf("ParseCertificate org CA: %v", err)
	}
	orgCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: orgCADER})
	if err := certStore.StoreCertificate(context.Background(), &pkistore.CertRecord{
		SerialNumber: orgCACert.SerialNumber.Text(16),
		CertType:     "org_intermediate_ca",
		OrgID:        orgID,
		SubjectCN:    orgCACert.Subject.CommonName,
		CertPEM:      string(orgCAPEM),
		Status:       "active",
		IssuedAt:     orgCACert.NotBefore,
		ExpiresAt:    orgCACert.NotAfter,
	}); err != nil {
		t.Fatalf("store org CA: %v", err)
	}

	// Issue member cert using pki package
	memberCert, memberKey, certDER, err := pki.CreateMemberCertificate(
		memberID, email, orgID, role,
		orgCACert, orgCAKey,
		365*24*time.Hour, nil,
	)
	if err != nil {
		t.Fatalf("CreateMemberCertificate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	serialHex := memberCert.SerialNumber.Text(16)

	return memberKey, memberCert, certPEM, serialHex
}

// --- Tests ---

func TestValidateSession(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})

	// Create a session
	sessionResp := mintTestSession(t, svc, memberKey, string(certPEM), serialHex, nil)

	// Validate the session
	resp, err := svc.ValidateSession(ctx, &ValidateSessionRequest{SessionToken: sessionResp.SessionToken})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if !resp.Valid {
		t.Error("session should be valid")
	}
	if resp.MemberID != "member-001" {
		t.Errorf("MemberID = %q, want %q", resp.MemberID, "member-001")
	}
	if resp.OrgID != "org-001" {
		t.Errorf("OrgID = %q, want %q", resp.OrgID, "org-001")
	}
}

func TestValidateSession_EmptyRegistrySerialRejected(t *testing.T) {
	svc, registry, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	if err := certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	}); err != nil {
		t.Fatalf("StoreCertificate: %v", err)
	}
	sessionResp := mintTestSession(t, svc, memberKey, string(certPEM), serialHex, nil)

	registry.mu.Lock()
	for _, entry := range registry.tokens {
		entry.CertSerial = ""
	}
	registry.mu.Unlock()

	resp, err := svc.ValidateSession(ctx, &ValidateSessionRequest{SessionToken: sessionResp.SessionToken})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if resp.Valid {
		t.Fatal("cert-session token with an empty registry serial should be rejected")
	}
}

func TestValidateSession_Invalid(t *testing.T) {
	svc, _, _, _ := setupTestSessionService(t)
	resp, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: "invalid-token"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Valid {
		t.Error("should be invalid")
	}
}

func TestRevokeSession(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})

	sessionResp := mintTestSession(t, svc, memberKey, string(certPEM), serialHex, nil)

	// Revoke
	err := svc.RevokeSession(ctx, sessionResp.SessionToken)
	if err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}

	// Validate should now fail
	resp, err := svc.ValidateSession(ctx, &ValidateSessionRequest{SessionToken: sessionResp.SessionToken})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if resp.Valid {
		t.Error("session should be invalid after revocation")
	}
}

func TestListSessions(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	_, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})

	// Create sessions — ListSessions uses the policyStore which returns
	// data from our mock. Since the mock's tokens map is empty (sessions
	// are stored in the tokenRegistry, not policyStore in this test setup),
	// we expect an empty list.
	ctx = principalCtx("org-001", "member-001", "admin")
	resp, err := svc.ListSessions(ctx, "member-001", "org-001")
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if resp == nil {
		t.Fatal("response is nil")
	}
}

func TestHasScope(t *testing.T) {
	session := &ValidateSessionResponse{
		Valid:  true,
		Scopes: []string{"vault:read", "vault:write"},
	}

	if !HasScope(session, "vault:read") {
		t.Error("expected HasScope to return true for vault:read")
	}
	if !HasScope(session, "vault:write") {
		t.Error("expected HasScope to return true for vault:write")
	}
	if HasScope(session, "vault:delete") {
		t.Error("expected HasScope to return false for vault:delete")
	}
	if HasScope(session, "") {
		t.Error("expected HasScope to return false for empty scope")
	}
}

func TestResolveScopes(t *testing.T) {
	svc, _, _, _ := setupTestSessionService(t)

	// Admin with no requested scopes should get all admin defaults
	scopes := svc.resolveScopes(nil, "admin")
	if len(scopes) != 4 {
		t.Errorf("admin default scopes: got %d, want 4", len(scopes))
	}

	// Member with no requested scopes
	scopes = svc.resolveScopes(nil, "member")
	if len(scopes) != 2 {
		t.Errorf("member default scopes: got %d, want 2", len(scopes))
	}

	// Readonly
	scopes = svc.resolveScopes(nil, "readonly")
	if len(scopes) != 1 {
		t.Errorf("readonly default scopes: got %d, want 1", len(scopes))
	}

	// Unknown role
	scopes = svc.resolveScopes(nil, "unknown")
	if len(scopes) != 1 || scopes[0] != "vault:read" {
		t.Errorf("unknown role scopes: got %v, want [vault:read]", scopes)
	}

	// Filtered scopes: member requesting admin-only scope
	scopes = svc.resolveScopes([]string{"vault:delete"}, "member")
	if len(scopes) != 2 {
		t.Errorf("member filtered to delete: got %d scopes (should fallback to defaults)", len(scopes))
	}

	// Filtered scopes: admin requesting subset
	scopes = svc.resolveScopes([]string{"vault:read"}, "admin")
	if len(scopes) != 1 || scopes[0] != "vault:read" {
		t.Errorf("admin requesting read: got %v, want [vault:read]", scopes)
	}
}

func TestGenerateNonce(t *testing.T) {
	n1, err := GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce: %v", err)
	}
	if len(n1) != 32 {
		t.Errorf("nonce length = %d, want 32", len(n1))
	}

	n2, _ := GenerateNonce()
	// Should be unique
	same := true
	for i := range n1 {
		if n1[i] != n2[i] {
			same = false
			break
		}
	}
	if same {
		t.Error("two nonces should not be identical")
	}
}

func TestSessionTokenValidAcrossServicesWithSharedSigningKey(t *testing.T) {
	generatedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(generatedKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	issuerKey, err := auth.LoadSessionSigningKey(string(keyPEM), "")
	if err != nil {
		t.Fatalf("load issuer signing key: %v", err)
	}
	validatorKey, err := auth.LoadSessionSigningKey(string(keyPEM), "")
	if err != nil {
		t.Fatalf("load validator signing key: %v", err)
	}

	registry := newMockTokenRegistry()
	certStore := newMockCertStore()
	policyStore := newMockPolicyStore()
	auditLogger := audit.NewAuditLogger(&mockAuditStore{})
	issuerService := NewSessionService(issuerKey, "test-issuer", time.Hour, registry, certStore, policyStore, auditLogger, store.NewMemoryChallengeStore())
	validatorService := NewSessionService(validatorKey, "test-issuer", time.Hour, registry, certStore, policyStore, auditLogger, store.NewMemoryChallengeStore())

	ctx := context.Background()
	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	if err := certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("StoreCertificate: %v", err)
	}

	created := mintTestSession(t, issuerService, memberKey, string(certPEM), serialHex, nil)

	validated, err := validatorService.ValidateSession(ctx, &ValidateSessionRequest{SessionToken: created.SessionToken})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if !validated.Valid {
		t.Fatal("token issued by one service should be valid in another service using the shared key")
	}
}

func TestCreateSessionByCert_CustomScopes(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})

	// Request specific scopes that override role defaults
	resp := mintTestSession(t, svc, memberKey, string(certPEM), serialHex, []string{"vault:read"})
	if len(resp.Scopes) != 1 {
		t.Errorf("expected 1 scope, got %d: %v", len(resp.Scopes), resp.Scopes)
	}
	if resp.Scopes[0] != "vault:read" {
		t.Errorf("scope = %q, want %q", resp.Scopes[0], "vault:read")
	}
}

func TestValidateSession_Expired(t *testing.T) {
	// Create a session service with very short TTL
	signingKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	registry := newMockTokenRegistry()
	certStore := newMockCertStore()
	policyStore := newMockPolicyStore()
	auditLogger := audit.NewAuditLogger(&mockAuditStore{})

	// Short TTL: 1 second. Sub-second TTLs truncate to the current second
	// and are rejected before persist (JWT exp is whole-second).
	svc := NewSessionService(signingKey, "test-issuer", 1*time.Second, registry, certStore, policyStore, auditLogger, store.NewMemoryChallengeStore())
	ctx := context.Background()

	// Set policy with SessionDurationSec=0 so it falls back to the 1s defaultTTL
	policyStore.mu.Lock()
	policyStore.policies["org-001"] = &store.OrgSecurityPolicy{
		OrgID:              "org-001",
		SessionDurationSec: 0,
		MaxSessionTokens:   10,
	}
	policyStore.mu.Unlock()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})

	sessionResp := mintTestSession(t, svc, memberKey, string(certPEM), serialHex, nil)

	// Wait past the truncated whole-second exp.
	time.Sleep(2 * time.Second)

	resp, err := svc.ValidateSession(ctx, &ValidateSessionRequest{SessionToken: sessionResp.SessionToken})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if resp.Valid {
		t.Error("session should be invalid after expiration")
	}
}

func TestResolveScopes_MasterRole(t *testing.T) {
	svc, _, _, _ := setupTestSessionService(t)

	scopes := svc.resolveScopes(nil, "master")
	// Master should get full scopes (same as admin: vault:read, vault:write, vault:delete, pki:issue)
	if len(scopes) < 4 {
		t.Errorf("master default scopes: got %d, want ≥4", len(scopes))
	}

	// Verify critical scopes are present
	scopeMap := make(map[string]bool)
	for _, s := range scopes {
		scopeMap[s] = true
	}
	if !scopeMap["vault:read"] {
		t.Error("master should have vault:read")
	}
	if !scopeMap["vault:write"] {
		t.Error("master should have vault:write")
	}
}

func TestResolveScopes_UnknownRole(t *testing.T) {
	svc, _, _, _ := setupTestSessionService(t)

	scopes := svc.resolveScopes(nil, "completely-unknown-role")
	if len(scopes) != 1 || scopes[0] != "vault:read" {
		t.Errorf("unknown role scopes: got %v, want [vault:read]", scopes)
	}
}

func TestResolveScopes_ExplicitOverride(t *testing.T) {
	svc, _, _, _ := setupTestSessionService(t)

	// Admin requesting only vault:read — should get just vault:read
	scopes := svc.resolveScopes([]string{"vault:read"}, "admin")
	if len(scopes) != 1 || scopes[0] != "vault:read" {
		t.Errorf("explicit override: got %v, want [vault:read]", scopes)
	}
}

func TestValidateSessionFromToken(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})

	sessionResp := mintTestSession(t, svc, memberKey, string(certPEM), serialHex, nil)

	resp, err := svc.ValidateSessionFromToken(ctx, sessionResp.SessionToken)
	if err != nil {
		t.Fatalf("ValidateSessionFromToken: %v", err)
	}
	if resp.MemberID != "member-001" {
		t.Errorf("MemberID = %q, want %q", resp.MemberID, "member-001")
	}
}

func TestValidateSessionFromToken_Invalid(t *testing.T) {
	svc, _, _, _ := setupTestSessionService(t)
	_, err := svc.ValidateSessionFromToken(context.Background(), "bad-token")
	if err == nil {
		t.Fatal("expected error for invalid token")
	}
}

func TestCreateSessionByCert(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)

	// Register the cert
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})

	nonce, sig := signIssuedChallenge(t, svc, memberKey, serialHex)

	resp, err := svc.CreateSessionByCert(ctx, &CreateSessionByCertRequest{
		CertPEM:     string(certPEM),
		SignedNonce: sig,
		Nonce:       nonce,
		Scopes:      []string{"vault:read"},
	})
	if err != nil {
		t.Fatalf("CreateSessionByCert: %v", err)
	}
	if resp.SessionToken == "" {
		t.Error("SessionToken is empty")
	}
	if resp.ExpiresAt.Before(time.Now()) {
		t.Error("ExpiresAt is in the past")
	}
}

func TestCreateSessionByCert_InvalidPEM(t *testing.T) {
	svc, _, _, _ := setupTestSessionService(t)
	_, err := svc.CreateSessionByCert(context.Background(), &CreateSessionByCertRequest{
		CertPEM:     "not-pem",
		SignedNonce: []byte("sig"),
		Nonce:       []byte("nonce"),
	})
	if err == nil {
		t.Fatal("expected error for invalid PEM")
	}
}

func TestCreateSessionByCert_BadSignature(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	_, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})

	ch, err := svc.IssueSessionChallenge(ctx, serialHex)
	if err != nil {
		t.Fatalf("IssueSessionChallenge: %v", err)
	}
	_, err = svc.CreateSessionByCert(ctx, &CreateSessionByCertRequest{
		CertPEM:     string(certPEM),
		SignedNonce: []byte("invalid-signature"),
		Nonce:       ch.Nonce,
	})
	if err == nil {
		t.Fatal("expected error for bad signature")
	}
}

func TestCreateSessionByCert_RevokedCert(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	rec := &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	}
	_ = certStore.StoreCertificate(ctx, rec)
	nonce, sig := signIssuedChallenge(t, svc, memberKey, serialHex)
	rec.Status = "revoked"
	_ = certStore.StoreCertificate(ctx, rec)

	_, err := svc.CreateSessionByCert(ctx, &CreateSessionByCertRequest{
		CertPEM:     string(certPEM),
		SignedNonce: sig,
		Nonce:       nonce,
	})
	if err == nil {
		t.Fatal("expected error for revoked cert")
	}
}

func TestRevokeMemberSessions(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})

	sessionResp := mintTestSession(t, svc, memberKey, string(certPEM), serialHex, nil)

	ctx = principalCtx("org-001", "member-001", "admin")
	count, err := svc.RevokeMemberSessions(ctx, "member-001", "org-001")
	if err != nil {
		t.Fatalf("RevokeMemberSessions: %v", err)
	}
	if count != 1 {
		t.Errorf("count = %d, want 1", count)
	}
	validated, err := svc.ValidateSession(context.Background(), &ValidateSessionRequest{SessionToken: sessionResp.SessionToken})
	if err != nil {
		t.Fatal(err)
	}
	if validated.Valid {
		t.Fatal("revoked member session remained valid")
	}
}

func signIssuedChallenge(t *testing.T, svc *SessionService, key *ecdsa.PrivateKey, serialHex string) ([]byte, []byte) {
	t.Helper()
	ch, err := svc.IssueSessionChallenge(context.Background(), serialHex)
	if err != nil {
		t.Fatalf("IssueSessionChallenge: %v", err)
	}
	hash := sha256Sum(ch.Nonce)
	sig, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}
	return ch.Nonce, sig
}

func TestCreateSessionByCert_ReplayNonce(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()
	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})
	nonce, sig := signIssuedChallenge(t, svc, memberKey, serialHex)
	req := &CreateSessionByCertRequest{CertPEM: string(certPEM), SignedNonce: sig, Nonce: nonce, Scopes: []string{"vault:read"}}
	if _, err := svc.CreateSessionByCert(ctx, req); err != nil {
		t.Fatalf("first CreateSessionByCert: %v", err)
	}
	if _, err := svc.CreateSessionByCert(ctx, req); err == nil {
		t.Fatal("expected replayed nonce to fail")
	}
}

func TestIssueSessionChallenge_UnknownSerial(t *testing.T) {
	svc, _, _, _ := setupTestSessionService(t)
	_, err := svc.IssueSessionChallenge(context.Background(), "missing-serial")
	if err == nil {
		t.Fatal("expected error for unknown serial")
	}
}

func TestCreateSessionByCert_UnissuedNonce(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()
	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	_ = certStore.StoreCertificate(ctx, &pkistore.CertRecord{
		SerialNumber: serialHex,
		CertType:     "member",
		OrgID:        "org-001",
		CertPEM:      string(certPEM),
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	})
	nonce, err := GenerateNonce()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256Sum(nonce)
	sig, err := ecdsa.SignASN1(rand.Reader, memberKey, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.CreateSessionByCert(ctx, &CreateSessionByCertRequest{
		CertPEM: string(certPEM), SignedNonce: sig, Nonce: nonce,
	})
	if err == nil {
		t.Fatal("expected unissued nonce to fail")
	}
}

// sha256Sum is a helper to compute SHA-256.
func sha256Sum(data []byte) [32]byte {
	return sha256.Sum256(data)
}

func storeActiveMember(t *testing.T, certStore *mockCertStore, orgID, serial, certPEM string) {
	t.Helper()
	if err := certStore.StoreCertificate(context.Background(), &pkistore.CertRecord{
		SerialNumber: serial,
		CertType:     "member",
		OrgID:        orgID,
		CertPEM:      certPEM,
		Status:       "active",
		IssuedAt:     time.Now().Add(-time.Hour),
		ExpiresAt:    time.Now().Add(365 * 24 * time.Hour),
	}); err != nil {
		t.Fatalf("store member: %v", err)
	}
}

func assertNoSessions(t *testing.T, registry *mockTokenRegistry) {
	t.Helper()
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	if len(registry.tokens) != 0 {
		t.Fatalf("created %d sessions, want 0", len(registry.tokens))
	}
}

func assertUnauthenticated(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected unauthenticated error")
	}
	assertErrorKind(t, err, ErrorUnauthenticated)
}

func selfSignedMemberPEM(t *testing.T, serial *big.Int, memberID, orgID, role string) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	memberExt, err := asn1.Marshal(memberID)
	if err != nil {
		t.Fatalf("marshal member id: %v", err)
	}
	orgExt, err := asn1.Marshal(orgID)
	if err != nil {
		t.Fatalf("marshal org id: %v", err)
	}
	roleExt, err := asn1.Marshal(role)
	if err != nil {
		t.Fatalf("marshal role: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: memberID},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		ExtraExtensions: []pkix.Extension{
			{Id: pki.OIDMemberID, Value: memberExt},
			{Id: pki.OIDOrgID, Value: orgExt},
			{Id: pki.OIDRole, Value: roleExt},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCreateSessionByCert_SelfSignedKnownSerial(t *testing.T) {
	svc, registry, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	_, memberCert, legitPEM, serialHex := createTestMemberCert(t, certStore)
	storeActiveMember(t, certStore, "org-001", serialHex, string(legitPEM))

	attackerKey, attackerPEM := selfSignedMemberPEM(t, memberCert.SerialNumber, "member-001", "org-001", "master")
	ch, err := svc.IssueSessionChallenge(ctx, serialHex)
	if err != nil {
		t.Fatalf("IssueSessionChallenge: %v", err)
	}
	sum := sha256Sum(ch.Nonce)
	sig, err := ecdsa.SignASN1(rand.Reader, attackerKey, sum[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}

	resp, err := svc.CreateSessionByCert(ctx, &CreateSessionByCertRequest{
		CertPEM:     string(attackerPEM),
		SignedNonce: sig,
		Nonce:       ch.Nonce,
	})
	if resp != nil {
		t.Fatal("self-signed certificate returned a session")
	}
	assertUnauthenticated(t, err)
	assertNoSessions(t, registry)
}

func TestCreateSessionByCert_SelfSignedRegistryPEM(t *testing.T) {
	svc, registry, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	// Org CA is active, but it did not issue this certificate.
	createTestMemberCert(t, certStore)
	serial := big.NewInt(99)
	key, certPEM := selfSignedMemberPEM(t, serial, "member-001", "org-001", "admin")
	serialHex := serial.Text(16)
	storeActiveMember(t, certStore, "org-001", serialHex, string(certPEM))

	nonce, sig := signIssuedChallenge(t, svc, key, serialHex)
	resp, err := svc.CreateSessionByCert(ctx, &CreateSessionByCertRequest{
		CertPEM:     string(certPEM),
		SignedNonce: sig,
		Nonce:       nonce,
	})
	if resp != nil {
		t.Fatal("self-signed registry certificate returned a session")
	}
	assertUnauthenticated(t, err)
	assertNoSessions(t, registry)
}

func TestCreateSessionByCert_PEMMismatch(t *testing.T) {
	svc, registry, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	storeActiveMember(t, certStore, "org-001", serialHex, string(certPEM))
	tampered := string(certPEM) + "\n"
	if tampered == string(certPEM) {
		t.Fatal("tampered PEM must differ from the registry PEM")
	}

	nonce, sig := signIssuedChallenge(t, svc, memberKey, serialHex)
	resp, err := svc.CreateSessionByCert(ctx, &CreateSessionByCertRequest{
		CertPEM:     tampered,
		SignedNonce: sig,
		Nonce:       nonce,
	})
	if resp != nil {
		t.Fatal("mismatched PEM returned a session")
	}
	assertUnauthenticated(t, err)
	assertNoSessions(t, registry)
}

func TestCreateSessionByCert_IdentityFromRegistry(t *testing.T) {
	svc, _, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	const (
		memberID = "member-from-registry"
		orgID    = "org-from-registry"
		role     = "readonly"
	)
	memberKey, _, certPEM, serialHex := createTestMemberCertFor(
		t, certStore, memberID, "registry@example.com", orgID, role,
	)
	storeActiveMember(t, certStore, orgID, serialHex, string(certPEM))

	resp := mintTestSession(t, svc, memberKey, string(certPEM), serialHex, nil)
	validated, err := svc.ValidateSession(ctx, &ValidateSessionRequest{SessionToken: resp.SessionToken})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if !validated.Valid {
		t.Fatal("session should be valid")
	}

	rec, err := certStore.GetCertificateBySerial(ctx, serialHex)
	if err != nil || rec == nil {
		t.Fatalf("registry record: %v", err)
	}
	stored, err := parseCertificatePEM(rec.CertPEM)
	if err != nil {
		t.Fatalf("parse registry PEM: %v", err)
	}
	if validated.MemberID != pki.ExtractOIDValue(stored, pki.OIDMemberID) || validated.MemberID != memberID {
		t.Errorf("MemberID = %q, want registry member %q", validated.MemberID, memberID)
	}
	if validated.OrgID != rec.OrgID || validated.OrgID != orgID {
		t.Errorf("OrgID = %q, want registry org %q", validated.OrgID, orgID)
	}
	if validated.Role != pki.ExtractOIDValue(stored, pki.OIDRole) || validated.Role != role {
		t.Errorf("Role = %q, want registry role %q", validated.Role, role)
	}
	if validated.CertSerial != rec.SerialNumber {
		t.Errorf("CertSerial = %q, want registry serial %q", validated.CertSerial, rec.SerialNumber)
	}
}

func TestCreateSessionByCert_ChainedRegistryCertSucceeds(t *testing.T) {
	svc, registry, certStore, _ := setupTestSessionService(t)
	ctx := context.Background()

	memberKey, _, certPEM, serialHex := createTestMemberCert(t, certStore)
	storeActiveMember(t, certStore, "org-001", serialHex, string(certPEM))

	resp := mintTestSession(t, svc, memberKey, string(certPEM), serialHex, []string{"vault:read"})
	if resp.SessionToken == "" {
		t.Fatal("SessionToken is empty")
	}
	if resp.ExpiresAt.Before(time.Now()) {
		t.Fatal("ExpiresAt is in the past")
	}

	validated, err := svc.ValidateSession(ctx, &ValidateSessionRequest{SessionToken: resp.SessionToken})
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if !validated.Valid {
		t.Fatal("chained registry certificate should create a valid session")
	}
	if validated.MemberID != "member-001" || validated.OrgID != "org-001" || validated.Role != "admin" {
		t.Fatalf("session identity = %s/%s/%s, want member-001/org-001/admin", validated.MemberID, validated.OrgID, validated.Role)
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	if len(registry.tokens) != 1 {
		t.Fatalf("sessions = %d, want 1", len(registry.tokens))
	}
}
