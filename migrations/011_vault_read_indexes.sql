-- Hot-path indexes for vault reads, audit chain head, and org CA lookup.
-- Idempotent: safe to re-run. Regular CREATE INDEX (not CONCURRENTLY) matches
-- the other migrations and can run inside a transaction.

BEGIN;

-- Latest live row for one key, and BatchRead's key = ANY(...) scan.
-- unique_active_version includes deleted and destroyed rows and orders key
-- before env_type_id, so it is a poor match for this predicate.
CREATE INDEX IF NOT EXISTS idx_vault_entries_live_key_version
  ON vault_entries (org_id, scope_id, entry_type, env_type_id, key, version DESC)
  WHERE destroyed = FALSE AND deleted_at IS NULL;

-- Hash-chain head and audit list: WHERE org_id = ? ORDER BY timestamp DESC.
-- The separate org_id and timestamp indexes do not serve that ORDER BY.
CREATE INDEX IF NOT EXISTS idx_kms_audit_log_org_timestamp
  ON kms_audit_log (org_id, timestamp DESC);

-- Active org CA lookup is already unique on (org_id) via
-- idx_certificates_active_org_ca in 006_env_ca.sql. Certificate serial lookup
-- is already UNIQUE on certificates.serial_number. key_versions.id is the
-- primary key used by DEK unwrap.

-- Live session lookup by subject during machine-session replacement.
CREATE INDEX IF NOT EXISTS idx_token_registry_subject_live
  ON token_registry (subject_hash, issued_at DESC)
  WHERE revoked = FALSE;

COMMIT;
