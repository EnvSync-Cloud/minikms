#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

COMPOSE_FILE="$PROJECT_DIR/docker-compose.test.yaml"

cleanup() {
    echo "Cleaning up test containers..."
    docker compose -f "$COMPOSE_FILE" down -v --remove-orphans 2>/dev/null || true
}
trap cleanup EXIT

echo "Starting test databases..."
docker compose -f "$COMPOSE_FILE" up -d --wait postgres-test redis-test

echo "Running migrations..."
export MINIKMS_DB_URL="postgres://minikms_test:testpass@localhost:5433/minikms_test?sslmode=disable"
psql -v ON_ERROR_STOP=1 "$MINIKMS_DB_URL" -f "$PROJECT_DIR/migrations/001_initial_schema.sql"
psql -v ON_ERROR_STOP=1 "$MINIKMS_DB_URL" -f "$PROJECT_DIR/migrations/002_vault_storage.sql"
psql -v ON_ERROR_STOP=1 "$MINIKMS_DB_URL" -f "$PROJECT_DIR/migrations/003_escrow_recovery.sql"
psql -v ON_ERROR_STOP=1 "$MINIKMS_DB_URL" -f "$PROJECT_DIR/migrations/004_multi_replica_ha.sql"
psql -v ON_ERROR_STOP=1 "$MINIKMS_DB_URL" -f "$PROJECT_DIR/migrations/005_leaf_cert_type.sql"
psql -v ON_ERROR_STOP=1 "$MINIKMS_DB_URL" -f "$PROJECT_DIR/migrations/006_env_ca.sql"
psql -v ON_ERROR_STOP=1 "$MINIKMS_DB_URL" -f "$PROJECT_DIR/migrations/007_pending_org_ca.sql"
psql -v ON_ERROR_STOP=1 "$MINIKMS_DB_URL" -f "$PROJECT_DIR/migrations/008_org_bootstrap_grants.sql"
psql -v ON_ERROR_STOP=1 "$MINIKMS_DB_URL" -f "$PROJECT_DIR/migrations/009_org_wrap_keys.sql"
psql -v ON_ERROR_STOP=1 "$MINIKMS_DB_URL" -f "$PROJECT_DIR/migrations/010_vault_entry_unique_nulls.sql"

echo "Running E2E tests..."
export MINIKMS_REDIS_URL="redis://localhost:6380/0"
export MINIKMS_ROOT_KEY="$(openssl rand -hex 32)"

cd "$PROJECT_DIR"
go test ./internal/store/... ./internal/service/... -tags=e2e -v -race -count=1

echo "E2E tests passed!"
