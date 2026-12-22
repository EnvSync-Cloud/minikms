package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func setupVaultPostgres(t *testing.T) *PostgresStore {
	t.Helper()
	dbURL := os.Getenv("MINIKMS_DB_URL")
	if dbURL == "" {
		t.Skip("MINIKMS_DB_URL not set")
	}
	ctx := context.Background()
	s, err := NewPostgresStore(ctx, dbURL)
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	sql, err := os.ReadFile(filepath.Join("..", "..", "migrations", "010_vault_entry_unique_nulls.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, string(sql)); err != nil {
		t.Fatalf("apply 010: %v", err)
	}
	return s
}

func TestVaultUniqueNullEnvTypeID(t *testing.T) {
	s := setupVaultPostgres(t)
	ctx := context.Background()
	orgID := "null-uniq-" + uuid.NewString()
	insert := `
		INSERT INTO vault_entries (org_id, scope_id, entry_type, key, env_type_id, encrypted_value, key_version_id, version)
		VALUES ($1, 'scope', 'env', 'KEY', NULL, $2, 'kv', 1)`
	if _, err := s.pool.Exec(ctx, insert, orgID, []byte("one")); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	_, err := s.pool.Exec(ctx, insert, orgID, []byte("two"))
	if err == nil {
		t.Fatal("duplicate NULL env_type_id version was accepted")
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteVersusMigrateNullEnvTypeID(t *testing.T) {
	s := setupVaultPostgres(t)
	ctx := context.Background()

	for i := 0; i < 8; i++ {
		orgID := fmt.Sprintf("race-%s-%d", uuid.NewString(), i)
		source := &VaultEntry{
			OrgID:          orgID,
			ScopeID:        "scope",
			EntryType:      "env",
			Key:            "KEY",
			EncryptedValue: []byte("v1"),
			KeyVersionID:   "kv",
		}
		if err := s.WriteVaultEntry(ctx, source); err != nil {
			t.Fatalf("seed write: %v", err)
		}
		if source.Version != 1 {
			t.Fatalf("seed version = %d", source.Version)
		}

		var wg sync.WaitGroup
		errCh := make(chan error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			entry := &VaultEntry{
				OrgID:          orgID,
				ScopeID:        "scope",
				EntryType:      "env",
				Key:            "KEY",
				EncryptedValue: []byte("live-write"),
				KeyVersionID:   "kv",
			}
			errCh <- s.WriteVaultEntry(ctx, entry)
		}()
		go func() {
			defer wg.Done()
			migrated := &VaultEntry{
				EncryptedValue: []byte("migrated"),
				KeyVersionID:   "kv",
			}
			errCh <- s.CommitMigratedVaultEntry(ctx, source, migrated)
		}()
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil && !errors.Is(err, ErrVaultSourceNotCurrent) {
				t.Fatalf("iteration %d: %v", i, err)
			}
		}

		rows, err := s.pool.Query(ctx, `
			SELECT version FROM vault_entries
			WHERE org_id = $1 AND scope_id = 'scope' AND entry_type = 'env' AND key = 'KEY'
			  AND env_type_id IS NULL AND destroyed = FALSE AND deleted_at IS NULL
			ORDER BY version`, orgID)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[int]int{}
		for rows.Next() {
			var version int
			if err := rows.Scan(&version); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			seen[version]++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		for version, n := range seen {
			if n != 1 {
				t.Fatalf("iteration %d: version %d has %d live rows", i, version, n)
			}
		}
		if len(seen) == 0 {
			t.Fatalf("iteration %d: no live rows", i)
		}
	}
}

func TestGetNextVaultVersionTakesLock(t *testing.T) {
	s := setupVaultPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	orgID := "next-" + uuid.NewString()
	v, err := s.GetNextVaultVersion(ctx, orgID, "scope", "env", "KEY", nil)
	if err != nil {
		t.Fatal(err)
	}
	if v != 1 {
		t.Fatalf("version = %d", v)
	}
}
