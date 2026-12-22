package keys

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/envsync-cloud/minikms/internal/crypto"
)

type memWrapStore struct {
	mu   sync.Mutex
	rows map[string]*OrgWrapKeyRecord
}

func newMemWrapStore() *memWrapStore {
	return &memWrapStore{rows: map[string]*OrgWrapKeyRecord{}}
}

func (s *memWrapStore) GetOrgWrapKey(_ context.Context, orgID string) (*OrgWrapKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.rows[orgID]
	if !ok {
		return nil, nil
	}
	cp := *rec
	cp.PublicKey = append([]byte(nil), rec.PublicKey...)
	cp.EncryptedPrivateKey = append([]byte(nil), rec.EncryptedPrivateKey...)
	return &cp, nil
}

func (s *memWrapStore) InsertOrgWrapKey(_ context.Context, rec *OrgWrapKeyRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rows[rec.OrgID]; ok {
		return errWrapKeyExists
	}
	cp := *rec
	cp.PublicKey = append([]byte(nil), rec.PublicKey...)
	cp.EncryptedPrivateKey = append([]byte(nil), rec.EncryptedPrivateKey...)
	s.rows[rec.OrgID] = &cp
	return nil
}

func TestOrgWrapKeyRoundTrip(t *testing.T) {
	holder := NewRootKeyHolder()
	if err := holder.Load(testRootKeyHex); err != nil {
		t.Fatal(err)
	}
	mgr := NewOrgWrapKeyManager(newMemWrapStore(), NewOrgKeyManager(holder))
	plain := []byte("vault-layer-1")
	aad := []byte("org-wrap")
	blob, err := mgr.Seal(context.Background(), "org-a", plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !crypto.IsMKHW(blob) {
		t.Fatal("seal did not produce MKHW")
	}
	got, err := mgr.Open(context.Background(), "org-a", blob, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q", got)
	}
}

func TestOrgWrapKeyConcurrentCreate(t *testing.T) {
	holder := NewRootKeyHolder()
	if err := holder.Load(testRootKeyHex); err != nil {
		t.Fatal(err)
	}
	store := newMemWrapStore()
	mgr := NewOrgWrapKeyManager(store, NewOrgKeyManager(holder))
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := mgr.Seal(context.Background(), "org-race", []byte("x"), []byte("org-race"))
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(store.rows) != 1 {
		t.Fatalf("rows = %d", len(store.rows))
	}
}

func TestOrgWrapKeyOpenMissing(t *testing.T) {
	holder := NewRootKeyHolder()
	if err := holder.Load(testRootKeyHex); err != nil {
		t.Fatal(err)
	}
	mgr := NewOrgWrapKeyManager(newMemWrapStore(), NewOrgKeyManager(holder))
	if _, err := mgr.Open(context.Background(), "org-missing", []byte("MKHWx"), []byte("aad")); err == nil {
		t.Fatal("open of missing wrap key succeeded")
	}
}

func TestIsUniqueViolationUsesPgError(t *testing.T) {
	if !isUniqueViolation(&pgconn.PgError{Code: "23505"}) {
		t.Fatal("23505 not treated as unique")
	}
	if isUniqueViolation(fmt.Errorf("duplicate key value violates unique constraint org_wrap_keys")) {
		t.Fatal("string match still used")
	}
	if !isUniqueViolation(errWrapKeyExists) {
		t.Fatal("sentinel not treated as unique")
	}
}

func TestOrgWrapKeyRejectsUnknownSuite(t *testing.T) {
	holder := NewRootKeyHolder()
	if err := holder.Load(testRootKeyHex); err != nil {
		t.Fatal(err)
	}
	st := newMemWrapStore()
	mgr := NewOrgWrapKeyManager(st, NewOrgKeyManager(holder))
	if _, err := mgr.Seal(context.Background(), "org-suite", []byte("x"), []byte("org-suite")); err != nil {
		t.Fatal(err)
	}
	st.rows["org-suite"].Suite = 0x0001
	if _, err := mgr.Open(context.Background(), "org-suite", []byte("MKHWx"), []byte("org-suite")); err == nil {
		t.Fatal("open accepted unknown suite")
	}
	if _, err := mgr.Seal(context.Background(), "org-suite", []byte("y"), []byte("org-suite")); err == nil {
		t.Fatal("seal accepted unknown suite")
	}
}

func TestOrgWrapKeyAAD(t *testing.T) {
	got := string(OrgWrapKeyAAD("org-a", crypto.SuiteXWing))
	want := fmt.Sprintf("wrap-key:org-a:%04x", crypto.SuiteXWing)
	if got != want {
		t.Fatalf("aad = %q, want %q", got, want)
	}
	if string(BootstrapSessionAAD("org-a")) != "bootstrap-session:org-a" {
		t.Fatal("bootstrap AAD mismatch")
	}
}
