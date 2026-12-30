# miniKMS

A lightweight, tenant-aware Key Management Service built in Go. miniKMS provides envelope encryption, a 3-level PKI hierarchy, and tamper-evident audit logging over gRPC.

## Why miniKMS Exists

Traditional secret management tools like HashiCorp Vault handle storage but don't provide fine-grained, per-tenant encryption key isolation. miniKMS fills this gap by offering:

- **Per-tenant key derivation** — each tenant gets an isolated master key derived via HKDF, with no shared key material between tenants
- **Per-scope DEKs** — within a tenant, each scope (application, service, environment) gets its own data encryption key
- **Envelope encryption** — data is encrypted with a DEK, and the DEK is encrypted with the tenant's master key, enabling key rotation without re-encrypting all data
- **Zero plaintext at rest** — all DEKs are stored encrypted; the root key is held only in memory

## Use Cases

- **Secret management backends** — encrypt secrets before storing them in Vault, databases, or object storage
- **Multi-tenant SaaS** — isolate encryption keys per customer/organization with automatic key provisioning
- **BYOK augmentation** — layer server-side KMS encryption on top of client-side (BYOK/PKI) encryption for defense-in-depth
- **Certificate management** — issue and manage certificates with a built-in 3-level PKI hierarchy
- **Compliance & audit** — hash-chained audit logs provide tamper-evident proof of all cryptographic operations

## Architecture

### Key Hierarchy

```
Root Key (256-bit, loaded from env at startup)
  └─ Tenant Master Key (derived via HKDF-SHA256 per tenant_id)
       └─ Scope DEK (random AES-256 key, encrypted with tenant master key)
            └─ Data (encrypted with scope DEK using AES-256-GCM)
```

- **Root Key**: A 256-bit hex-encoded key provided via `MINIKMS_ROOT_KEY` env var. Never persisted to disk.
- **Tenant Master Key**: Deterministically derived from the root key using HKDF with configurable salt. No database storage needed.
- **Scope DEK**: Random AES-256 key generated per scope. Stored encrypted (wrapped by tenant master key) in PostgreSQL with version tracking.

### Key Hierarchy & Encryption Flow

```mermaid
graph TD
    RK[Root Key<br/>256-bit, in-memory only] -->|HKDF-SHA256| TMK[Tenant Master Key<br/>per org_id, deterministic]
    TMK -->|AES-256-GCM wrap| DEK[Scope DEK<br/>per app_id, stored encrypted]
    DEK -->|AES-256-GCM + AAD| ED[Encrypted Data]
    RK -->|Shamir 3-of-5| KES[Key Escrow Shares<br/>disaster recovery]

    style RK fill:#e74c3c,color:#fff
    style TMK fill:#e67e22,color:#fff
    style DEK fill:#2ecc71,color:#fff
    style ED fill:#3498db,color:#fff
    style KES fill:#9b59b6,color:#fff
```

### PKI Certificate Chain

```mermaid
graph TD
    ROOT[Root CA<br/>P-384, self-signed<br/>MaxPathLen: 1] -->|signs| ORG[Org Intermediate CA<br/>P-384, MaxPathLen: 0<br/>OID: org_id]
    ORG -->|signs| MEMBER[Member Certificate<br/>P-256, IsCA: false<br/>ExtKeyUsage: ClientAuth<br/>OID: member_id, org_id, role]
    ORG -->|issues| CRL[CRL<br/>Certificate Revocation List]
    CRL -.->|revokes| MEMBER

    style ROOT fill:#e74c3c,color:#fff
    style ORG fill:#e67e22,color:#fff
    style MEMBER fill:#2ecc71,color:#fff
    style CRL fill:#95a5a6,color:#fff
```

### Encrypt Request Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant KMS as KMSService
    participant DEK as AppDEKManager
    participant DB as PostgreSQL
    participant OKM as OrgKeyManager
    participant RKH as RootKeyHolder
    participant Crypto as crypto

    C->>KMS: Encrypt(tenant_id, scope_id, plaintext, aad)
    KMS->>DEK: GetOrCreateDEK(tenant_id, scope_id)
    DEK->>DB: GetActiveKeyVersion()
    alt No active DEK
        DEK->>Crypto: GenerateKey()
        DEK->>OKM: DeriveOrgKey(tenant_id)
        OKM->>RKH: GetKey()
        OKM->>Crypto: DeriveOrgMasterKey(rootKey, orgID)
        DEK->>Crypto: Encrypt(orgKey, dek, aad)
        DEK->>DB: CreateKeyVersion(encryptedDEK)
    end
    DEK-->>KMS: plaintext DEK, keyVersionID
    KMS->>Crypto: Encrypt(dek, plaintext, aad)
    KMS->>DEK: IncrementAndCheckRotation(keyVersionID)
    KMS-->>C: base64(ciphertext), keyVersionID
```

### gRPC Services

| Service | Description |
|---------|-------------|
| `KMSService` | Encrypt, Decrypt, BatchEncrypt, BatchDecrypt — core envelope encryption |
| `PKIService` | 3-level certificate hierarchy: Root CA → Org Intermediate CA → Member Certificate |
| `AuditService` | Hash-chained tamper-evident audit log queries |

### Cryptographic Primitives

| Primitive | Usage |
|-----------|-------|
| AES-256-GCM | Data encryption (DEK → ciphertext) and DEK wrapping |
| HKDF-SHA256 | Root key → tenant master key derivation |
| Shamir Secret Sharing | Key escrow for disaster recovery (GF(256) arithmetic) |
| X.509 / ECDSA | PKI certificate issuance and validation |

## Configuration

All configuration is via environment variables:

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `MINIKMS_ROOT_KEY` | Conditional | — | 256-bit hex-encoded root encryption key |
| `MINIKMS_ROOT_KEY_FILE` | Conditional | — | Path to a mounted 256-bit hex-encoded root key; recommended for production |
| `MINIKMS_ROOT_CA_CERT` | Conditional | — | Shared Root CA certificate PEM |
| `MINIKMS_ROOT_CA_CERT_FILE` | Conditional | — | Path to the shared Root CA certificate PEM; recommended for production |
| `MINIKMS_ROOT_CA_KEY` | Conditional | — | Shared P-384 Root CA private key PEM |
| `MINIKMS_ROOT_CA_KEY_FILE` | Conditional | — | Path to the shared P-384 Root CA private key PEM; recommended for production |
| `MINIKMS_SESSION_SIGNING_KEY` | Conditional | — | P-256 private key in PKCS#8 or SEC1 PEM format |
| `MINIKMS_SESSION_SIGNING_KEY_FILE` | Conditional | — | Path to a mounted P-256 PEM private key; recommended for production |
| `MINIKMS_TLS_CA_FILE` | Required if TLS | — | Client CA PEM. Required whenever `MINIKMS_TLS_ENABLED=true` (mTLS) |
| `MINIKMS_DB_URL` | Yes | — | PostgreSQL connection string |
| `MINIKMS_REDIS_URL` | Yes | — | Redis connection string (DEK caching) |
| `MINIKMS_GRPC_ADDR` | No | `0.0.0.0:50051` | gRPC listen address. Always bound |
| `MINIKMS_UNIX_SOCKET` | No | empty | Optional Unix socket listener in addition to TCP. Absolute path. Empty keeps TCP only. Socket mode is `0660` |
| `MINIKMS_DB_POOL_MAX` | No | `20` | Postgres pool max connections |
| `MINIKMS_DB_POOL_MIN` | No | `5` | Postgres pool min connections |
| `MINIKMS_DB_STATEMENT_TIMEOUT_MS` | No | `30000` | Per-statement timeout. `0` disables it. A value already in `MINIKMS_DB_URL` wins |
| `MINIKMS_DB_IDLE_IN_TX_TIMEOUT_MS` | No | `60000` | Idle-in-transaction timeout. `0` disables it |
| `MINIKMS_RATE_LIMIT_PER_SECOND` | No | `100` | Sustained token refill per principal |
| `MINIKMS_RATE_LIMIT_BURST` | No | `200` | Token bucket capacity. A cold bucket starts full |
| `MINIKMS_RATE_LIMIT_BATCH_ACCOUNTING` | No | `rpc` | `rpc` charges `Vault.BatchRead` one token. `keys` charges one token per key, capped at 200 |
| `MINIKMS_HKDF_SALT` | No | `envsync-minikms-v1` | HKDF salt for key derivation |
| `MINIKMS_TLS_ENABLED` | No | `false` | Enable mTLS for gRPC. Startup refuses to listen when this is false unless `MINIKMS_ALLOW_INSECURE=true` |
| `MINIKMS_ALLOW_INSECURE` | No | `false` | Local-development opt-in for a plaintext listener. Do not set this in production |
| `MINIKMS_HYBRID_KEM_MODE` | No | `off` | `on` writes vault layer 2 as X-Wing MKHW and member wraps as MKHM. MKHM is a format change plus org AAD; it is not post-quantum confidentiality to the member. Hybrid-on is incompatible with legacy ECDH-only BYOK clients until app-repo AC-8. `ClientSideDecrypt` of MKHM wraps returns FailedPrecondition. Reads of hybrid vault blobs work when this is `off`. Unknown values refuse startup |
| `MINIKMS_REFLECTION_ENABLED` | No | `false` | Register gRPC server reflection. Off unless set to true |
| `MINIKMS_TLS_CERT` | Required if TLS | — | TLS certificate file path |
| `MINIKMS_TLS_KEY` | Required if TLS | — | TLS private key file path |

### Vault BatchRead and single-pod traffic

`VaultService.BatchRead` returns the latest live value of up to 200 keys that share one organization, app (`scope_id`), entry type, and env. The session is checked once and must belong to `org_id`. Each item is either a `VaultReadResponse` or a per-key `error_code` (`not_found`, `failed_precondition`, `invalid_argument`, `internal`). One missing key does not fail the RPC and does not reveal another tenant's data. `Read`, `ReadVersion`, and `List` are unchanged.

Keys that share a DEK are unwrapped once per batch. The org CA unwrap is also once per batch.

The default rate limit remains 100 requests/second with a burst of 200. That burst can reject a co-located API that still calls `Read` once per key. Prefer `BatchRead` (one token in the default `rpc` accounting). Set `MINIKMS_RATE_LIMIT_BATCH_ACCOUNTING=keys` when a batch must spend one token per key; the burst then has to be at least the batch size. Raise `MINIKMS_RATE_LIMIT_PER_SECOND` and `MINIKMS_RATE_LIMIT_BURST` for a trusted single-pod deployment instead of turning the limiter off.

`MINIKMS_UNIX_SOCKET` adds a Unix listener beside TCP so a co-located client can dial `unix:///…` . TCP on `MINIKMS_GRPC_ADDR` stays up. mTLS rules are unchanged. The gRPC server allows keepalive pings every 10 seconds without an open stream, pings idle connections every 20 seconds, and caps concurrent streams at 4096 per connection.

Postgres uses pgx prepared-statement caching. Hot vault reads use `idx_vault_entries_live_key_version` from `migrations/011_vault_read_indexes.sql`.

Exactly one of `MINIKMS_SESSION_SIGNING_KEY` and
`MINIKMS_SESSION_SIGNING_KEY_FILE` must be configured. All miniKMS replicas must
use the same key so that sessions remain valid across restarts and can be
verified by every replica.

Exactly one value or file source must also be configured for the root encryption
key, Root CA certificate, and Root CA private key. Every replica must receive
the same material. See the [Kubernetes HA deployment guide](docs/kubernetes-ha-deployment.md).

### Hybrid KEM mode (MKHW / MKHM)

`MINIKMS_HYBRID_KEM_MODE=on` changes two write paths:

- Vault layer 2 is sealed as MKHW to the org X-Wing wrap key. The X-Wing seed
  is stored under AES-GCM with the org master key. That path is PQ-hybrid
  confidentiality for vault data held by miniKMS.
- New member wraps are sealed as MKHM. MKHM is a format plus org AAD: the
  Org CA is X-Wing-sealed, then the 32-byte X-Wing seed is classically
  ECDH-wrapped to the member. Breaking that ECDH recovers the seed and then
  the Org CA. MKHM is not post-quantum confidentiality to the member.

The same flag turns both on. Historical ECIES rows can still be returned to
BYOK clients, but after hybrid-on, new `AddMember` wraps are MKHM. An
ECDH-only client cannot unwrap the Org CA, so it cannot read remaining ECIES
either. Turning the flag back off does not rewrite stored MKHM. Hybrid-on is
incompatible with current ECDH-only BYOK clients until the app-repo AC-8
client work. `ClientSideDecrypt` returns `FailedPrecondition` when the member
wrap is MKHM.

`minikms-backfill` rewrites every live vault entry (all versions; `deleted_at IS
NULL AND destroyed = FALSE`) from P-384 ECIES layer 2 to MKHW in place. Dry-run
is the default. A commit requires `MINIKMS_HYBRID_KEM_MODE=on`,
`--dry-run=false`, and `--confirm`. `--verify` classifies live rows as MKHW or
ECIES and reports soft-deleted and destroyed inventory counts without writing.
By default the command opens ECIES using only the active durable Org CA. Rows
sealed to a pre-rotation historical Org CA, or recoverable only through another
member's wrap, are skipped. Pass `--include-historical-ca` only when you
explicitly intend to move those rows onto the org-wide MKHW managed-read
boundary. Soft-deleted and destroyed rows are not rewritten.

## Deployment

### Prerequisites

- Go 1.26+
- PostgreSQL 15+
- Redis 7+

### Database Setup

Run the migration to create the required tables:

```bash
psql $MINIKMS_DB_URL -f migrations/001_initial_schema.sql
psql $MINIKMS_DB_URL -f migrations/002_vault_storage.sql
psql $MINIKMS_DB_URL -f migrations/003_escrow_recovery.sql
psql $MINIKMS_DB_URL -f migrations/004_multi_replica_ha.sql
psql $MINIKMS_DB_URL -f migrations/005_leaf_cert_type.sql
psql $MINIKMS_DB_URL -f migrations/006_env_ca.sql
psql $MINIKMS_DB_URL -f migrations/007_pending_org_ca.sql
psql $MINIKMS_DB_URL -f migrations/008_org_bootstrap_grants.sql
psql $MINIKMS_DB_URL -f migrations/009_org_wrap_keys.sql
psql $MINIKMS_DB_URL -f migrations/010_vault_entry_unique_nulls.sql
```

This creates the key, token, certificate, revocation, audit, vault, and versioned
`key_escrow_sets` / `key_escrow_shares` storage used by miniKMS.

Migration `010_vault_entry_unique_nulls.sql` changes `unique_active_version` to
`UNIQUE NULLS NOT DISTINCT` so two rows cannot share a version when
`env_type_id` is NULL. Older concurrent writes could already have stored that
shape. 010 does not delete those ciphertexts: it keeps the newest live row at
its version, assigns extras unused versions, and sets `deleted_at` on the extras
so they cannot become the latest live value. Renumbered NULL-`env_type_id`
duplicates are recorded in `vault_entry_dedup_map`. Destroy of the original
version also destroys every mapped reassigned version. Inspect remaining
duplicates with:

```sql
SELECT org_id, scope_id, entry_type, key, version, count(*)
FROM vault_entries
WHERE env_type_id IS NULL
GROUP BY 1, 2, 3, 4, 5
HAVING count(*) > 1;
```

For root and Org CA disaster recovery, enable the audited Shamir escrow flow and
follow the [escrow recovery runbook](docs/escrow-recovery-runbook.md). The
`minikms-escrow` admin CLI exports owner-only custodian packages, enforces the
configured K-of-N threshold, and creates a fresh share generation after every
successful recovery.

### Run Locally

```bash
# Set required env vars
export MINIKMS_ROOT_KEY="$(openssl rand -hex 32)"
openssl ecparam -name secp384r1 -genkey -noout -out ./root-ca-key.pem
openssl req -new -x509 -key ./root-ca-key.pem -sha384 -days 3650 \
  -subj "/CN=miniKMS Root CA/O=EnvSync" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out ./root-ca-cert.pem
chmod 600 ./root-ca-key.pem
export MINIKMS_ROOT_CA_CERT_FILE="./root-ca-cert.pem"
export MINIKMS_ROOT_CA_KEY_FILE="./root-ca-key.pem"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ./session-signing-key.pem
chmod 600 ./session-signing-key.pem
export MINIKMS_SESSION_SIGNING_KEY_FILE="./session-signing-key.pem"
export MINIKMS_DB_URL="postgres://user:pass@localhost:5432/minikms?sslmode=disable"
export MINIKMS_REDIS_URL="redis://localhost:6379/0"
# Local development only. Omit this and set MINIKMS_TLS_ENABLED=true in any shared environment.
export MINIKMS_ALLOW_INSECURE=true

# Build and run
make build
make run
```

### Production Session Signing Key

The session signing key is a long-lived ES256 private key. miniKMS does not
generate an ephemeral fallback: startup fails if the key is missing, invalid,
not P-256, or configured through both supported sources.

Generate the key once:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -out session-signing-key.pem
chmod 600 session-signing-key.pem
```

Store the PEM in a secret manager and mount it read-only into each miniKMS
replica. For example, a container can use:

```yaml
services:
  minikms:
    environment:
      MINIKMS_SESSION_SIGNING_KEY_FILE: /run/secrets/minikms-session-signing-key
    secrets:
      - minikms-session-signing-key

secrets:
  minikms-session-signing-key:
    file: ./session-signing-key.pem
```

Kubernetes deployments should mount the same Secret into every pod and point
`MINIKMS_SESSION_SIGNING_KEY_FILE` at the mounted file. Do not commit the key,
include it in images, or print it in logs. Back up the secret securely: losing
or replacing it invalidates all active sessions.

Direct PEM injection through `MINIKMS_SESSION_SIGNING_KEY` is supported for
secret-injection platforms that provide environment values, but a mounted file
avoids exposing the private key through environment inspection.

Signing-key rotation is not automatic. Replacing the configured key immediately
invalidates existing sessions. A future zero-downtime rotation mechanism should
add JWT `kid` headers and retain the previous verification key for at least the
maximum session lifetime.

### Docker

```bash
# Build the image
make docker-build

# Run with docker-compose (includes PostgreSQL and Redis)
docker compose up minikms
```

The Dockerfile uses a multi-stage build (Go 1.26 builder → Alpine 3.21 runtime) and exposes port 50051.

### Docker Compose

miniKMS is included in the project's `docker-compose.yaml`:

```yaml
minikms:
  build:
    context: .
    dockerfile: Dockerfile
  ports:
    - "50051:50051"
  environment:
    MINIKMS_DB_URL: postgres://user:pass@postgres:5432/minikms?sslmode=disable
    MINIKMS_REDIS_URL: redis://redis:6379/1
    MINIKMS_ROOT_KEY: ${MINIKMS_ROOT_KEY}
    MINIKMS_SESSION_SIGNING_KEY_FILE: /run/secrets/minikms-session-signing-key
    MINIKMS_GRPC_ADDR: 0.0.0.0:50051
    MINIKMS_ALLOW_INSECURE: "true"
  depends_on:
    - postgres
    - redis
```

## API Reference

### KMSService

#### Encrypt

Encrypt a plaintext value with the scope's DEK. Automatically provisions a DEK if one doesn't exist for the tenant/scope pair.

```protobuf
rpc Encrypt(EncryptRequest) returns (EncryptResponse);

message EncryptRequest {
    string tenant_id = 1;   // Tenant identifier
    string scope_id = 2;    // Scope/namespace identifier
    bytes plaintext = 3;
    string aad = 4;         // Additional Authenticated Data
}

message EncryptResponse {
    bytes ciphertext = 1;
    string key_version_id = 2;
}
```

#### Decrypt

```protobuf
rpc Decrypt(DecryptRequest) returns (DecryptResponse);

message DecryptRequest {
    string tenant_id = 1;
    string scope_id = 2;
    bytes ciphertext = 3;
    string aad = 4;
    string key_version_id = 5;
}
```

#### BatchEncrypt / BatchDecrypt

Encrypt or decrypt multiple items in a single call for better throughput.

### PKIService

3-level certificate hierarchy:

1. **Root CA** — self-signed, long-lived
2. **Org Intermediate CA** — per-tenant, signed by Root CA
3. **Member Certificate** — per-user/service, signed by Org CA

### AuditService

Query hash-chained audit log entries. Each entry contains:

```
entry_hash = SHA256(previous_hash || timestamp || action || actor_id || details)
```

This provides tamper-evidence: modifying any historical entry breaks the hash chain.

## Development

```bash
# Build
make build

# Run tests
make test

# Regenerate protobuf code
make proto

# Build Docker image
make docker-build
```

### Project Structure

```
minikms/
├── api/proto/minikms/v1/   # Protobuf service definitions
│   ├── kms.proto           # KMS encrypt/decrypt service
│   ├── pki.proto           # PKI certificate service
│   └── audit.proto         # Audit log service
├── cmd/minikms/            # Application entrypoint
│   └── main.go
├── internal/
│   ├── config/             # Environment-based configuration
│   ├── crypto/             # Cryptographic primitives
│   │   ├── aes256gcm.go    # AES-256-GCM encrypt/decrypt
│   │   ├── hkdf.go         # HKDF key derivation
│   │   └── shamir.go       # Shamir Secret Sharing (GF(256))
│   ├── keys/               # Key management
│   │   ├── root_key.go     # Singleton root key holder
│   │   ├── org_key.go      # HKDF-derived tenant master keys
│   │   └── app_dek.go      # Per-scope DEK lifecycle
│   ├── service/            # gRPC service implementations
│   │   ├── kms_service.go  # KMS encrypt/decrypt handlers
│   │   └── key_service.go  # Key provisioning handlers
│   └── store/              # Data access layer
│       └── postgres.go     # PostgreSQL key_versions queries
├── migrations/
│   └── 001_initial_schema.sql
├── Dockerfile
├── Makefile
└── go.mod
```

## Releases

`VERSION` at the repository root is the release version. It contains `X.Y.Z` or `X.Y.Z-rc.N`. This series starts at `0.2.0`.

```bash
make bump SPEC=rc        # 0.2.0 -> 0.2.0-rc.1; a later rc increments N
make bump SPEC=stable    # 0.2.0-rc.N -> 0.2.0
make bump SPEC=patch     # next stable patch from the X.Y.Z core
make bump SPEC=0.3.0     # set an explicit version
```

`patch`, `minor`, and `major` bump the numeric core and write a stable version. On `0.2.0-rc.1`, `patch` writes `0.2.1`. Use `stable` to drop the rc suffix and keep the same core.

Rc tags are created automatically when a pull request is merged into `dev`. That merge pushes to `dev`, the bump workflow runs, and its guard accepts the merged pull request. The workflow writes the next `X.Y.Z-rc.N` into `VERSION`, commits it, and pushes an annotated `vX.Y.Z-rc.N` tag. The release app's own bump push is skipped by the guard. A manual rc tag push is only an owner-run fallback. An owner can also run the bump workflow with `workflow_dispatch` to tag the current `dev` tip. Stable tags are still created by hand. Commit the `VERSION` change first, then tag that commit, so `VERSION` matches the tag. Stable promotion will be automated in a later phase.

The release workflow accepts tags `vX.Y.Z` and `vX.Y.Z-rc.N`. It checks `VERSION` against the tag, builds `linux/amd64` and `linux/arm64` images, and creates a GitHub release. App install, permissions, and repository variables are in [docs/release-app.md](docs/release-app.md).

A stable tag publishes image tags `X.Y.Z`, `X.Y`, `latest`, `stable`, and `sha-<short>`, and is marked as the latest GitHub release. An rc tag publishes only `X.Y.Z-rc.N` and `sha-<short>`. That image is a prerelease and does not move `latest` or `stable`.

## Security Considerations

- The **root key** is the most sensitive piece of data. It should be injected via a secure mechanism (e.g., Kubernetes secrets, cloud KMS unsealing) and never written to disk or logs.
- **HKDF salt** should be consistent across deployments. Changing it will make existing tenant master keys underivable.
- **Key rotation**: New DEK versions can be created per scope. Old versions remain available for decryption via `key_version_id`. Encrypt operations always use the latest version.
- **Shamir Secret Sharing** enables splitting the root key into N shares with a threshold of K for disaster recovery.
