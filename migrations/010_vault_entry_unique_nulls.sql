-- Treat NULL env_type_id as equal in the vault version unique key.
-- PostgreSQL UNIQUE allows multiple NULLs by default, so live backfill and
-- ordinary Write could insert the same version for the gRPC-default key shape.
-- Requires PostgreSQL 15+ (already required by miniKMS).
--
-- Existing deployments may already have duplicate (org_id, scope_id, entry_type,
-- key, env_type_id, version) rows where env_type_id IS NULL. Adding
-- UNIQUE NULLS NOT DISTINCT would fail on those rows. Reconcile first:
-- keep the newest live row at its original version, move extras to unused
-- versions, and set deleted_at so they cannot become the latest live value.
-- encrypted_value is never deleted. Inspect leftovers with:
--
--   SELECT org_id, scope_id, entry_type, key, version, count(*)
--   FROM vault_entries
--   WHERE env_type_id IS NULL
--   GROUP BY 1, 2, 3, 4, 5
--   HAVING count(*) > 1;

BEGIN;

ALTER TABLE vault_entries DROP CONSTRAINT IF EXISTS unique_active_version;

WITH ranked AS (
  SELECT
    id,
    org_id,
    scope_id,
    entry_type,
    key,
    env_type_id,
    ROW_NUMBER() OVER (
      PARTITION BY org_id, scope_id, entry_type, key, env_type_id, version
      ORDER BY (deleted_at IS NULL AND NOT destroyed) DESC, created_at DESC, id DESC
    ) AS keep_rank
  FROM vault_entries
),
extras AS (
  SELECT id, org_id, scope_id, entry_type, key, env_type_id
  FROM ranked
  WHERE keep_rank > 1
),
maxv AS (
  SELECT org_id, scope_id, entry_type, key, env_type_id,
         COALESCE(MAX(version), 0) AS max_version
  FROM vault_entries
  GROUP BY org_id, scope_id, entry_type, key, env_type_id
),
assigned AS (
  SELECT
    extras.id,
    maxv.max_version + ROW_NUMBER() OVER (
      PARTITION BY extras.org_id, extras.scope_id, extras.entry_type, extras.key, extras.env_type_id
      ORDER BY extras.id
    ) AS new_version
  FROM extras
  JOIN maxv
    ON extras.org_id = maxv.org_id
   AND extras.scope_id = maxv.scope_id
   AND extras.entry_type = maxv.entry_type
   AND extras.key = maxv.key
   AND extras.env_type_id IS NOT DISTINCT FROM maxv.env_type_id
)
UPDATE vault_entries ve
SET
  version = assigned.new_version,
  deleted_at = COALESCE(ve.deleted_at, NOW())
FROM assigned
WHERE ve.id = assigned.id;

ALTER TABLE vault_entries ADD CONSTRAINT unique_active_version
  UNIQUE NULLS NOT DISTINCT (org_id, scope_id, entry_type, key, env_type_id, version);

COMMIT;
