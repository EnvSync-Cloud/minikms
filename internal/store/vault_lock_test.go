package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultAdvisoryLockSQL(t *testing.T) {
	if !strings.Contains(vaultAdvisoryLockSQL, "pg_advisory_xact_lock") {
		t.Fatalf("lock SQL = %q", vaultAdvisoryLockSQL)
	}
	if vaultEnvLockKey(nil) != "" {
		t.Fatal("nil env lock key")
	}
	env := "production"
	if vaultEnvLockKey(&env) != "production" {
		t.Fatal("env lock key")
	}
}

func TestMigration010VaultUniqueNulls(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "migrations", "010_vault_entry_unique_nulls.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("UNIQUE NULLS NOT DISTINCT")) {
		t.Fatal("migration 010 missing UNIQUE NULLS NOT DISTINCT")
	}
	b2, err := os.ReadFile(filepath.Join("..", "..", "migrations", "002_vault_storage.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b2, []byte("UNIQUE NULLS NOT DISTINCT")) {
		t.Fatal("migration 002 missing UNIQUE NULLS NOT DISTINCT")
	}
}
