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
		var writeErr, migrateErr error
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
			writeErr = s.WriteVaultEntry(ctx, entry)
		}()
		go func() {
			defer wg.Done()
			migrated := &VaultEntry{
				EncryptedValue: []byte("migrated"),
				KeyVersionID:   "kv",
			}
			migrateErr = s.CommitMigratedVaultEntry(ctx, source, migrated)
		}()
		wg.Wait()
		if writeErr != nil {
			t.Fatalf("iteration %d: live write: %v", i, writeErr)
		}
		if migrateErr != nil && !errors.Is(migrateErr, ErrVaultSourceNotCurrent) {
			t.Fatalf("iteration %d: migrate: %v", i, migrateErr)
		}

		rows, err := s.pool.Query(ctx, `
			SELECT version, encrypted_value FROM vault_entries
			WHERE org_id = $1 AND scope_id = 'scope' AND entry_type = 'env' AND key = 'KEY'
			  AND env_type_id IS NULL AND destroyed = FALSE AND deleted_at IS NULL
			ORDER BY version`, orgID)
		if err != nil {
			t.Fatal(err)
		}
		type liveRow struct {
			version int
			value   []byte
		}
		var live []liveRow
		seen := map[int]int{}
		for rows.Next() {
			var row liveRow
			if err := rows.Scan(&row.version, &row.value); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			live = append(live, row)
			seen[row.version]++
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
		if len(live) == 0 {
			t.Fatalf("iteration %d: no live rows", i)
		}
		latest := live[len(live)-1]
		if string(latest.value) != "live-write" {
			t.Fatalf("iteration %d: latest v%d = %q, want live-write", i, latest.version, latest.value)
		}
	}
}

func TestMigration010ReassignsDuplicateNullEnvVersions(t *testing.T) {
	s := setupVaultPostgres(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `ALTER TABLE vault_entries DROP CONSTRAINT IF EXISTS unique_active_version`); err != nil {
		t.Fatalf("drop constraint: %v", err)
	}
	orgID := "dup-null-" + uuid.NewString()
	insert := `
		INSERT INTO vault_entries (org_id, scope_id, entry_type, key, env_type_id, encrypted_value, key_version_id, version)
		VALUES ($1, 'scope', 'env', 'KEY', NULL, $2, 'kv', 1)`
	if _, err := s.pool.Exec(ctx, insert, orgID, []byte("first")); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if _, err := s.pool.Exec(ctx, insert, orgID, []byte("second")); err != nil {
		t.Fatalf("duplicate insert: %v", err)
	}
	sql, err := os.ReadFile(filepath.Join("..", "..", "migrations", "010_vault_entry_unique_nulls.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, string(sql)); err != nil {
		t.Fatalf("apply 010 with duplicates: %v", err)
	}

	rows, err := s.pool.Query(ctx, `
		SELECT version, encrypted_value, deleted_at IS NULL
		FROM vault_entries
		WHERE org_id = $1 AND scope_id = 'scope' AND entry_type = 'env' AND key = 'KEY'
		  AND env_type_id IS NULL AND destroyed = FALSE
		ORDER BY version`, orgID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type row struct {
		version int
		value   []byte
		live    bool
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.version, &r.value, &r.live); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("rows = %d, want 2 (historical values must be kept)", len(got))
	}
	seenVer := map[int]int{}
	seenVal := map[string]bool{}
	var live []row
	for _, r := range got {
		seenVer[r.version]++
		seenVal[string(r.value)] = true
		if r.live {
			live = append(live, r)
		}
	}
	for version, n := range seenVer {
		if n != 1 {
			t.Fatalf("version %d still duplicated (%d rows)", version, n)
		}
	}
	if !seenVal["first"] || !seenVal["second"] {
		t.Fatalf("values = %v, want first and second", seenVal)
	}
	if len(live) != 1 {
		t.Fatalf("live rows = %d, want 1", len(live))
	}
	if live[0].version != 1 {
		t.Fatalf("canonical live version = %d, want 1", live[0].version)
	}

	_, err = s.pool.Exec(ctx, insert, orgID, []byte("three"))
	if err == nil {
		t.Fatal("duplicate NULL env_type_id version was accepted after 010")
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("err = %v", err)
	}
}

func TestMigration010DestroyFollowsDedupMap(t *testing.T) {
	s := setupVaultPostgres(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `ALTER TABLE vault_entries DROP CONSTRAINT IF EXISTS unique_active_version`); err != nil {
		t.Fatalf("drop constraint: %v", err)
	}
	orgID := "dup-destroy-" + uuid.NewString()
	insert := `
		INSERT INTO vault_entries (org_id, scope_id, entry_type, key, env_type_id, encrypted_value, key_version_id, version)
		VALUES ($1, 'scope', 'env', 'KEY', NULL, $2, 'kv', 1)`
	if _, err := s.pool.Exec(ctx, insert, orgID, []byte("first")); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if _, err := s.pool.Exec(ctx, insert, orgID, []byte("second")); err != nil {
		t.Fatalf("duplicate insert: %v", err)
	}
	sql, err := os.ReadFile(filepath.Join("..", "..", "migrations", "010_vault_entry_unique_nulls.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, string(sql)); err != nil {
		t.Fatalf("apply 010 with duplicates: %v", err)
	}

	var originalVersion, reassignedVersion int
	err = s.pool.QueryRow(ctx, `
		SELECT original_version, reassigned_version
		FROM vault_entry_dedup_map
		WHERE org_id = $1 AND scope_id = 'scope' AND entry_type = 'env' AND key = 'KEY'`, orgID).
		Scan(&originalVersion, &reassignedVersion)
	if err != nil {
		t.Fatalf("dedup map: %v", err)
	}
	if originalVersion != 1 {
		t.Fatalf("original_version = %d, want 1", originalVersion)
	}
	if reassignedVersion == originalVersion {
		t.Fatalf("reassigned_version = %d, want a new number", reassignedVersion)
	}

	n, err := s.DestroyVaultEntry(ctx, orgID, "scope", "env", "KEY", nil, originalVersion)
	if err != nil {
		t.Fatalf("Destroy(%d): %v", originalVersion, err)
	}
	if n < 2 {
		t.Fatalf("destroyed %d rows, want both the retained and reassigned versions", n)
	}

	retained, err := s.GetVaultEntryVersion(ctx, orgID, "scope", "env", "KEY", nil, originalVersion)
	if err != nil {
		t.Fatalf("ReadVersion(%d): %v", originalVersion, err)
	}
	if retained != nil {
		t.Fatalf("ReadVersion(%d) returned a live row after Destroy", originalVersion)
	}
	reassigned, err := s.GetVaultEntryVersion(ctx, orgID, "scope", "env", "KEY", nil, reassignedVersion)
	if err != nil {
		t.Fatalf("ReadVersion(%d): %v", reassignedVersion, err)
	}
	if reassigned != nil {
		t.Fatalf("ReadVersion(%d) returned a reassigned row after Destroy(originalVersion)", reassignedVersion)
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
