-- Treat NULL env_type_id as equal in the vault version unique key.
-- PostgreSQL UNIQUE allows multiple NULLs by default, so live backfill and
-- ordinary Write could insert the same version for the gRPC-default key shape.
-- Requires PostgreSQL 15+ (already required by miniKMS).

BEGIN;

ALTER TABLE vault_entries DROP CONSTRAINT IF EXISTS unique_active_version;
ALTER TABLE vault_entries ADD CONSTRAINT unique_active_version
  UNIQUE NULLS NOT DISTINCT (org_id, scope_id, entry_type, key, env_type_id, version);

COMMIT;
