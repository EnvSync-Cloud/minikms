BEGIN;

CREATE TABLE IF NOT EXISTS org_bootstrap_grants (
    org_id     TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMIT;
