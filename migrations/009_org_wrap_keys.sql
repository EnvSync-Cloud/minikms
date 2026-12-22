BEGIN;

-- Per-organization X-Wing wrap keys. Applied even when MINIKMS_HYBRID_KEM_MODE=off.
-- Rows are created on the first hybrid write for an organization.
CREATE TABLE IF NOT EXISTS org_wrap_keys (
    org_id                 TEXT PRIMARY KEY,
    suite                  SMALLINT NOT NULL,
    public_key             BYTEA NOT NULL,
    encrypted_private_key  BYTEA NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMIT;
