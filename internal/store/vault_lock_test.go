package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMachineSessionAdvisoryLockSQL(t *testing.T) {
	if !strings.Contains(machineSessionAdvisoryLockSQL, "pg_advisory_xact_lock") {
		t.Fatalf("lock SQL = %q", machineSessionAdvisoryLockSQL)
	}
	if !strings.Contains(machineSessionAdvisoryLockSQL, "minikms:machine-session:") {
		t.Fatalf("lock SQL missing machine-session key: %q", machineSessionAdvisoryLockSQL)
	}
	if !strings.Contains(revokeTokensBySubjectKeepNewestSQL, "FROM live WHERE jti = $3") {
		t.Fatal("keepNewest SQL must keep keepJTI only when it is live")
	}
	if !strings.Contains(revokeTokensBySubjectKeepNewestSQL, "clock_timestamp()") {
		t.Fatal("keepNewest live set must use current database time after the lock wait")
	}
	if !strings.Contains(revokeTokensBySubjectKeepNewestSQL, "c.expires_at") {
		t.Fatal("keepNewest live set must exclude expired backing certificates")
	}
	if strings.Contains(revokeTokensBySubjectKeepNewestSQL, "expires_at > NOW()") {
		t.Fatal("keepNewest live set still uses transaction-start NOW()")
	}
	if !strings.Contains(machineSessionReplacementLiveSQL, "clock_timestamp()") {
		t.Fatal("replacement liveness check must use current database time")
	}
	if !strings.Contains(machineSessionReplacementLiveSQL, "c.expires_at") {
		t.Fatal("replacement liveness check must reject an expired backing certificate")
	}
	if strings.Contains(machineSessionReplacementLiveSQL, "NOW()") {
		t.Fatal("replacement liveness check still uses transaction-start NOW()")
	}
}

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
	if !bytes.Contains(b, []byte("keep_rank")) || !bytes.Contains(b, []byte("deleted_at")) {
		t.Fatal("migration 010 missing non-destructive duplicate reconciliation")
	}
	if !bytes.Contains(b, []byte("vault_entry_dedup_map")) ||
		!bytes.Contains(b, []byte("original_version")) ||
		!bytes.Contains(b, []byte("reassigned_version")) {
		t.Fatal("migration 010 missing vault_entry_dedup_map for Destroy of renumbered NULL-env duplicates")
	}
	b2, err := os.ReadFile(filepath.Join("..", "..", "migrations", "002_vault_storage.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b2, []byte("UNIQUE NULLS NOT DISTINCT")) {
		t.Fatal("migration 002 missing UNIQUE NULLS NOT DISTINCT")
	}
}
