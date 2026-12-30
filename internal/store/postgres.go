package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/envsync-cloud/minikms/internal/audit"
	"github.com/envsync-cloud/minikms/internal/auth"
	"github.com/envsync-cloud/minikms/internal/escrow"
	"github.com/envsync-cloud/minikms/internal/keys"
	"github.com/envsync-cloud/minikms/internal/pkistore"
)

// --- VaultEntry types ---

// VaultEntry represents a row in the vault_entries table.
type VaultEntry struct {
	ID             string
	OrgID          string
	ScopeID        string
	EntryType      string
	Key            string
	EnvTypeID      *string
	EncryptedValue []byte
	KeyVersionID   string
	Version        int
	CreatedAt      time.Time
	DeletedAt      *time.Time
	Destroyed      bool
	CreatedBy      *string
}

// ErrVaultSourceNotCurrent is returned when a migrated vault insert finds the
// captured source version is no longer the latest live row.
var ErrVaultSourceNotCurrent = errors.New("vault source is no longer the latest live version")

// ErrVaultSourceNotLive is returned when an in-place layer-2 rewrite finds the
// captured source version is missing, soft-deleted, or destroyed.
var ErrVaultSourceNotLive = errors.New("vault source is no longer a live row")

// VaultRowCounts is the inventory of vault_entries rows by liveness.
type VaultRowCounts struct {
	Live      int
	Deleted   int
	Destroyed int
}

const vaultAdvisoryLockSQL = `SELECT pg_advisory_xact_lock(hashtextextended('minikms:vault:' || $1 || ':' || $2 || ':' || $3 || ':' || $4 || ':' || $5, 0))`

// machineSessionAdvisoryLockSQL serializes persist+retain for one org+subject
// across replicas. The lock is transaction-scoped and released on commit or
// rollback. $1 is org_id, $2 is subject_hash.
const machineSessionAdvisoryLockSQL = `SELECT pg_advisory_xact_lock(hashtextextended('minikms:machine-session:' || $1 || ':' || $2, 0))`

const insertTokenRegistrySQL = `INSERT INTO token_registry (jti, subject_hash, jwt_hash, issued_at, expires_at, revoked, cert_serial, scopes)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`

// revokeTokensBySubjectKeepNewestSQL keeps at most $4 live tokens for a
// subject. $3 (keepJTI) occupies a slot only when it is currently live, so a
// revoked keepJTI cannot displace newer sessions. Liveness uses
// clock_timestamp() so a replacement that expired while waiting on the
// subject advisory lock is not treated as live (NOW() is transaction start).
const revokeTokensBySubjectKeepNewestSQL = `WITH live AS (
			SELECT t.jti, t.issued_at
			FROM token_registry AS t
			INNER JOIN certificates AS c ON c.serial_number = t.cert_serial
			WHERE c.org_id = $1
			  AND t.subject_hash = $2
			  AND t.revoked = FALSE
			  AND t.expires_at > clock_timestamp()
			  AND c.expires_at > clock_timestamp()
			  AND c.status = 'active'
		),
		keepers AS (
			SELECT jti FROM live WHERE jti = $3
			UNION
			SELECT jti FROM (
				SELECT live.jti
				FROM live
				WHERE live.jti <> $3
				ORDER BY live.issued_at DESC, live.jti DESC
				LIMIT GREATEST($4::int - (SELECT COUNT(*)::int FROM live WHERE jti = $3), 0)
			) newest_others
		)
		UPDATE token_registry AS t
		SET revoked = TRUE
		WHERE t.jti IN (SELECT live.jti FROM live)
		  AND NOT EXISTS (SELECT 1 FROM keepers k WHERE k.jti = t.jti)`

const revokeTokensBySubjectExceptSQL = `UPDATE token_registry AS t
		 SET revoked = TRUE
		 FROM certificates AS c
		 WHERE t.cert_serial = c.serial_number
		   AND c.org_id = $1
		   AND t.subject_hash = $2
		   AND t.jti <> $3
		   AND t.revoked = FALSE
		   AND t.expires_at > NOW()`

// machineSessionReplacementLiveSQL is the post-lock check that the inserted
// replacement is still usable. clock_timestamp() is wall-clock time; NOW()
// would still accept a token that expired during pg_advisory_xact_lock.
// Validation also rejects an expired backing certificate, so that expiry is
// part of liveness here. No row or revoked=true rolls the transaction back.
const machineSessionReplacementLiveSQL = `SELECT t.revoked
		 FROM token_registry t
		 INNER JOIN certificates c ON c.serial_number = t.cert_serial
		 WHERE t.jti = $1
		   AND t.expires_at > clock_timestamp()
		   AND c.expires_at > clock_timestamp()
		   AND c.status = 'active'`

func vaultEnvLockKey(envTypeID *string) string {
	if envTypeID == nil {
		return ""
	}
	return *envTypeID
}

func lockVaultKey(ctx context.Context, tx pgx.Tx, orgID, scopeID, entryType, key string, envTypeID *string) error {
	_, err := tx.Exec(ctx, vaultAdvisoryLockSQL, orgID, scopeID, entryType, key, vaultEnvLockKey(envTypeID))
	return err
}

// VaultListItem represents a summary entry for vault listing.
type VaultListItem struct {
	Key           string
	LatestVersion int
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// OrgSecurityPolicy represents a row in the org_security_policy table.
type OrgSecurityPolicy struct {
	OrgID              string
	RequireBYOK        bool
	SessionDurationSec int
	MaxSessionTokens   int
	RequireMFAForAdmin bool
	ShamirThreshold    int
	ShamirTotalShares  int
}

// PostgresStore implements all store interfaces using PostgreSQL via pgx.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// PoolSettings tunes the miniKMS Postgres pool.
// Zero StatementTimeout or IdleInTxTimeout leaves that server setting alone
// unless the connection string already sets it.
type PoolSettings struct {
	MaxConns         int32
	MinConns         int32
	StatementTimeout time.Duration
	IdleInTxTimeout  time.Duration
	ApplicationName  string
}

// DefaultPoolSettings matches the historical hardcoded pool (20 max, 5 min)
// and adds a 30s statement timeout plus a 60s idle-in-transaction timeout.
func DefaultPoolSettings() PoolSettings {
	return PoolSettings{
		MaxConns:         20,
		MinConns:         5,
		StatementTimeout: 30 * time.Second,
		IdleInTxTimeout:  60 * time.Second,
		ApplicationName:  "minikms",
	}
}

// NewPostgresStore creates a new PostgresStore with DefaultPoolSettings.
func NewPostgresStore(ctx context.Context, connString string) (*PostgresStore, error) {
	return newPostgresStore(ctx, connString, DefaultPoolSettings())
}

func newPostgresStore(ctx context.Context, connString string, settings PoolSettings) (*PostgresStore, error) {
	config, err := pgxpool.ParseConfig(connString)
	if err != nil {
		return nil, fmt.Errorf("failed to parse DB config: %w", err)
	}
	applyPoolSettings(config, settings)
	config.MaxConnLifetime = 30 * time.Minute
	config.MaxConnIdleTime = 5 * time.Minute
	// An unset connect_timeout otherwise becomes pgx's 2 minute dial. An
	// explicit value above bootPingTimeout would consume the startup budget
	// in one attempt. ParseConfig bakes that value into DialFunc, so replace
	// the dialer in the same branch. A smaller positive timeout is kept.
	if config.ConnConfig.ConnectTimeout <= 0 || config.ConnConfig.ConnectTimeout > bootPingTimeout {
		config.ConnConfig.ConnectTimeout = bootPingTimeout
		config.ConnConfig.DialFunc = (&net.Dialer{Timeout: bootPingTimeout}).DialContext
	}

	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create connection pool: %w", err)
	}

	pingCtx, pingCancel := context.WithTimeout(ctx, config.ConnConfig.ConnectTimeout)
	defer pingCancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	return &PostgresStore{pool: pool}, nil
}

// Close closes the connection pool.
func (s *PostgresStore) Close() {
	s.pool.Close()
}

// applyPoolSettings sets pool size, prepared-statement caching, and session
// timeouts. A runtime parameter already present on the parsed URL is kept.
func applyPoolSettings(config *pgxpool.Config, settings PoolSettings) {
	if settings.MaxConns <= 0 {
		settings.MaxConns = DefaultPoolSettings().MaxConns
	}
	if settings.MinConns <= 0 {
		settings.MinConns = DefaultPoolSettings().MinConns
	}
	if settings.MinConns > settings.MaxConns {
		settings.MinConns = settings.MaxConns
	}
	config.MaxConns = settings.MaxConns
	config.MinConns = settings.MinConns
	// Cache the prepared statement for each hot query on the connection.
	// pgx's default is already this mode; set it so a zero config cannot fall
	// through to the simple protocol.
	config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheStatement
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = map[string]string{}
	}
	if settings.ApplicationName != "" {
		if _, ok := config.ConnConfig.RuntimeParams["application_name"]; !ok {
			config.ConnConfig.RuntimeParams["application_name"] = settings.ApplicationName
		}
	}
	setDurationParam(config, "statement_timeout", settings.StatementTimeout)
	setDurationParam(config, "idle_in_transaction_session_timeout", settings.IdleInTxTimeout)
}

func setDurationParam(config *pgxpool.Config, name string, d time.Duration) {
	if d <= 0 {
		return
	}
	if _, ok := config.ConnConfig.RuntimeParams[name]; ok {
		return
	}
	config.ConnConfig.RuntimeParams[name] = strconv.FormatInt(d.Milliseconds(), 10)
}

// --- DEKStore interface implementation ---

func (s *PostgresStore) GetActiveKeyVersion(ctx context.Context, orgID, appID string) (*keys.KeyVersionRecord, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT id, org_id, app_id, key_type, version, encrypted_key, encryption_count, max_encryptions, status
		 FROM key_versions
		 WHERE org_id = $1 AND app_id = $2 AND status = 'active'
		 ORDER BY version DESC LIMIT 1`,
		orgID, appID)

	var r keys.KeyVersionRecord
	err := row.Scan(&r.ID, &r.OrgID, &r.AppID, &r.KeyType, &r.Version,
		&r.EncryptedKey, &r.EncryptionCount, &r.MaxEncryptions, &r.Status)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// GetKeyVersion returns a specific key version only when it belongs to the
// requested org and app. Status is intentionally unrestricted because retired
// versions must remain available for decrypting historical ciphertext.
func (s *PostgresStore) GetKeyVersion(ctx context.Context, orgID, appID, keyVersionID string) (*keys.KeyVersionRecord, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT id, org_id, app_id, key_type, version, encrypted_key, encryption_count, max_encryptions, status
		 FROM key_versions
		 WHERE id = $1 AND org_id = $2 AND app_id = $3 AND key_type = 'app_dek'
		 LIMIT 1`,
		keyVersionID, orgID, appID)

	var r keys.KeyVersionRecord
	err := row.Scan(&r.ID, &r.OrgID, &r.AppID, &r.KeyType, &r.Version,
		&r.EncryptedKey, &r.EncryptionCount, &r.MaxEncryptions, &r.Status)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// GetKeyVersions loads many DEK rows in one query. The org and app predicates
// stay in the SQL so a caller cannot read another tenant's key by guessing an id.
func (s *PostgresStore) GetKeyVersions(ctx context.Context, orgID, appID string, ids []string) ([]*keys.KeyVersionRecord, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, org_id, app_id, key_type, version, encrypted_key, encryption_count, max_encryptions, status
		 FROM key_versions
		 WHERE id = ANY($1) AND org_id = $2 AND app_id = $3 AND key_type = 'app_dek'`,
		ids, orgID, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []*keys.KeyVersionRecord
	for rows.Next() {
		var r keys.KeyVersionRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.AppID, &r.KeyType, &r.Version,
			&r.EncryptedKey, &r.EncryptionCount, &r.MaxEncryptions, &r.Status); err != nil {
			return nil, err
		}
		records = append(records, &r)
	}
	return records, rows.Err()
}

func (s *PostgresStore) CreateKeyVersion(ctx context.Context, record *keys.KeyVersionRecord) error {
	record.ID = uuid.New().String()
	_, err := s.pool.Exec(ctx,
		`INSERT INTO key_versions (id, org_id, app_id, key_type, version, encrypted_key, encryption_count, max_encryptions, status, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW(), NOW())`,
		record.ID, record.OrgID, record.AppID, record.KeyType, record.Version,
		record.EncryptedKey, record.EncryptionCount, record.MaxEncryptions, record.Status)
	return err
}

func (s *PostgresStore) IncrementEncryptionCount(ctx context.Context, keyVersionID string) (int64, error) {
	var newCount int64
	err := s.pool.QueryRow(ctx,
		`UPDATE key_versions SET encryption_count = encryption_count + 1, updated_at = NOW()
		 WHERE id = $1
		 RETURNING encryption_count`,
		keyVersionID).Scan(&newCount)
	return newCount, err
}

func (s *PostgresStore) UpdateKeyStatus(ctx context.Context, keyVersionID string, status string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE key_versions SET status = $1, updated_at = NOW() WHERE id = $2`,
		status, keyVersionID)
	return err
}

// --- TokenRegistry interface implementation ---

// ClaimBootstrapSession records the one-time org grant and its session together.
// A revoked or expired session does not allow another grant.
func (s *PostgresStore) ClaimBootstrapSession(ctx context.Context, orgID string, entry *auth.TokenEntry, sealedToken []byte) (bool, error) {
	if orgID == "" || entry == nil || entry.JTI == "" || len(sealedToken) == 0 {
		return false, fmt.Errorf("bootstrap grant is incomplete")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var inserted string
	err = tx.QueryRow(ctx,
		`INSERT INTO org_bootstrap_grants (org_id, session_token, member_serial) VALUES ($1, $2, $3)
		 ON CONFLICT (org_id) DO NOTHING
		 RETURNING org_id`, orgID, sealedToken, entry.CertSerial).Scan(&inserted)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO token_registry (jti, subject_hash, jwt_hash, issued_at, expires_at, revoked, cert_serial, scopes)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		entry.JTI, entry.SubjectHash, entry.JWTHash, entry.IssuedAt, entry.ExpiresAt, entry.Revoked, entry.CertSerial, entry.Scopes); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// RecoverBootstrapSession returns the session committed with the grant.
// It does not mint another session.
func (s *PostgresStore) RecoverBootstrapSession(ctx context.Context, orgID string) ([]byte, string, bool, error) {
	var token []byte
	var serial *string
	err := s.pool.QueryRow(ctx,
		`SELECT session_token, member_serial FROM org_bootstrap_grants WHERE org_id = $1`, orgID).Scan(&token, &serial)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	if len(token) == 0 {
		return nil, "", false, nil
	}
	memberSerial := ""
	if serial != nil {
		memberSerial = *serial
	}
	return token, memberSerial, true, nil
}

// ErrBootstrapGrantChanged means another replacement committed the grant first.
var ErrBootstrapGrantChanged = errors.New("bootstrap grant changed")

// ReplaceBootstrapSession revokes the previous jti and stores a new sealed session
// on the existing grant. The update matches the sealed token that was read, so a
// concurrent replacement cannot leave a second live token behind.
func (s *PostgresStore) ReplaceBootstrapSession(ctx context.Context, orgID, oldJTI string, previousSealed []byte, entry *auth.TokenEntry, sealedToken []byte) error {
	if orgID == "" || entry == nil || entry.JTI == "" || len(previousSealed) == 0 || len(sealedToken) == 0 {
		return fmt.Errorf("bootstrap session replacement is incomplete")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx,
		`UPDATE org_bootstrap_grants SET session_token = $2, member_serial = $3
		 WHERE org_id = $1 AND session_token = $4`,
		orgID, sealedToken, entry.CertSerial, previousSealed)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrBootstrapGrantChanged
	}
	if oldJTI != "" {
		if _, err := tx.Exec(ctx, `UPDATE token_registry SET revoked = true WHERE jti = $1`, oldJTI); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO token_registry (jti, subject_hash, jwt_hash, issued_at, expires_at, revoked, cert_serial, scopes)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		entry.JTI, entry.SubjectHash, entry.JWTHash, entry.IssuedAt, entry.ExpiresAt, entry.Revoked, entry.CertSerial, entry.Scopes); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) BootstrapGrantUsed(ctx context.Context, orgID string) (bool, error) {
	var used bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM org_bootstrap_grants WHERE org_id = $1)`, orgID).Scan(&used)
	return used, err
}

func (s *PostgresStore) StoreToken(ctx context.Context, entry *auth.TokenEntry) error {
	_, err := s.pool.Exec(ctx, insertTokenRegistrySQL,
		entry.JTI, entry.SubjectHash, entry.JWTHash, entry.IssuedAt, entry.ExpiresAt, entry.Revoked, entry.CertSerial, entry.Scopes)
	return err
}

func (s *PostgresStore) GetToken(ctx context.Context, jti string) (*auth.TokenEntry, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT t.jti, t.subject_hash, t.jwt_hash, t.issued_at, t.expires_at, t.revoked,
		        COALESCE(t.cert_serial, ''),
		        COALESCE(c.status, ''),
		        COALESCE(t.scopes, '{}'),
		        c.expires_at
		 FROM token_registry t
		 LEFT JOIN certificates c
		   ON COALESCE(t.cert_serial, '') <> ''
		  AND c.serial_number = t.cert_serial
		 WHERE t.jti = $1`, jti)

	var e auth.TokenEntry
	var certExp *time.Time
	err := row.Scan(&e.JTI, &e.SubjectHash, &e.JWTHash, &e.IssuedAt, &e.ExpiresAt, &e.Revoked, &e.CertSerial, &e.CertStatus, &e.Scopes, &certExp)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if certExp != nil {
		e.CertExpiresAt = *certExp
	}
	return &e, nil
}

func (s *PostgresStore) RevokeToken(ctx context.Context, jti string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE token_registry SET revoked = true WHERE jti = $1`, jti)
	return err
}

func (s *PostgresStore) CleanupExpired(ctx context.Context) error {
	_, err := s.pool.Exec(ctx,
		`DELETE FROM token_registry WHERE expires_at < NOW()`)
	return err
}

// --- EscrowStore interface implementation ---

func (s *PostgresStore) GetActiveEscrowSet(ctx context.Context, orgID, keyType string) (*escrow.Set, []*escrow.Share, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT id, org_id, key_type, total_shares, threshold, secret_hash, status, created_at, recovered_at
		 FROM key_escrow_sets
		 WHERE org_id = $1 AND key_type = $2 AND status = 'active'
		 LIMIT 1`, orgID, keyType)

	var set escrow.Set
	if err := row.Scan(&set.ID, &set.OrgID, &set.KeyType, &set.TotalShares, &set.Threshold,
		&set.SecretHash, &set.Status, &set.CreatedAt, &set.RecoveredAt); err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil, nil
		}
		return nil, nil, err
	}

	rows, err := s.pool.Query(ctx,
		`SELECT id, set_id, share_index, encrypted_share, share_hash, custodian_id, created_at, exported_at
		 FROM key_escrow_shares
		 WHERE set_id = $1
		 ORDER BY share_index`, set.ID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	shares := make([]*escrow.Share, 0, set.TotalShares)
	for rows.Next() {
		var share escrow.Share
		if err := rows.Scan(&share.ID, &share.SetID, &share.ShareIndex, &share.EncryptedShare,
			&share.ShareHash, &share.CustodianID, &share.CreatedAt, &share.ExportedAt); err != nil {
			return nil, nil, err
		}
		shares = append(shares, &share)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(shares) != set.TotalShares {
		return nil, nil, fmt.Errorf("escrow set %s has %d shares, expected %d", set.ID, len(shares), set.TotalShares)
	}
	return &set, shares, nil
}

func (s *PostgresStore) ReplaceEscrowSet(ctx context.Context, set *escrow.Set, shares []*escrow.Share, recoveredSetID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if recoveredSetID != "" {
		result, err := tx.Exec(ctx,
			`UPDATE key_escrow_sets
			 SET status = 'retired', recovered_at = NOW()
			 WHERE id = $1 AND org_id = $2 AND key_type = $3 AND status = 'active'`,
			recoveredSetID, set.OrgID, set.KeyType)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return fmt.Errorf("active recovered escrow set changed during recovery")
		}
	} else {
		if _, err := tx.Exec(ctx,
			`UPDATE key_escrow_sets SET status = 'retired'
			 WHERE org_id = $1 AND key_type = $2 AND status = 'active'`,
			set.OrgID, set.KeyType); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(ctx,
		`INSERT INTO key_escrow_sets
		 (id, org_id, key_type, total_shares, threshold, secret_hash, status, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, 'active', $7)`,
		set.ID, set.OrgID, set.KeyType, set.TotalShares, set.Threshold, set.SecretHash, set.CreatedAt); err != nil {
		return err
	}

	for _, share := range shares {
		if _, err := tx.Exec(ctx,
			`INSERT INTO key_escrow_shares
			 (id, org_id, share_index, total_shares, threshold, encrypted_share, custodian_id, created_at, set_id, share_hash)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			share.ID, set.OrgID, share.ShareIndex, set.TotalShares, set.Threshold,
			share.EncryptedShare, share.CustodianID, share.CreatedAt, set.ID, share.ShareHash); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) MarkEscrowShareExported(ctx context.Context, setID string, shareIndex int, exportedAt time.Time) error {
	result, err := s.pool.Exec(ctx,
		`UPDATE key_escrow_shares SET exported_at = $1
		 WHERE set_id = $2 AND share_index = $3`, exportedAt, setID, shareIndex)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return fmt.Errorf("escrow share not found")
	}
	return nil
}

// --- AuditStore interface implementation ---

func (s *PostgresStore) GetLatestEntryHash(ctx context.Context, orgID string) (string, error) {
	var hash string
	err := s.pool.QueryRow(ctx,
		`SELECT entry_hash FROM kms_audit_log
		 WHERE org_id = $1
		 ORDER BY timestamp DESC LIMIT 1`,
		orgID).Scan(&hash)
	if err == pgx.ErrNoRows {
		return audit.GenesisHash, nil
	}
	if err != nil {
		return "", err
	}
	return hash, nil
}

func (s *PostgresStore) InsertEntry(ctx context.Context, entry *audit.AuditEntry) error {
	entry.ID = uuid.New().String()
	_, err := s.pool.Exec(ctx,
		`INSERT INTO kms_audit_log (id, previous_hash, entry_hash, timestamp, action, actor_id, org_id, details, request_jwt_hash)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		entry.ID, entry.PreviousHash, entry.EntryHash, entry.Timestamp,
		entry.Action, entry.ActorID, entry.OrgID, entry.Details, entry.RequestJWTHash)
	return err
}

func (s *PostgresStore) GetEntries(ctx context.Context, orgID string, limit, offset int) ([]*audit.AuditEntry, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, previous_hash, entry_hash, timestamp, action, actor_id, org_id, details, request_jwt_hash
		 FROM kms_audit_log
		 WHERE org_id = $1
		 ORDER BY timestamp DESC
		 LIMIT $2 OFFSET $3`,
		orgID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []*audit.AuditEntry
	for rows.Next() {
		var e audit.AuditEntry
		if err := rows.Scan(&e.ID, &e.PreviousHash, &e.EntryHash, &e.Timestamp,
			&e.Action, &e.ActorID, &e.OrgID, &e.Details, &e.RequestJWTHash); err != nil {
			return nil, err
		}
		e.Timestamp = e.Timestamp.UTC()
		entries = append(entries, &e)
	}
	return entries, rows.Err()
}

func (s *PostgresStore) VerifyChain(ctx context.Context, orgID string) (bool, error) {
	entries, err := s.GetEntries(ctx, orgID, 10000, 0)
	if err != nil {
		return false, err
	}
	if len(entries) == 0 {
		return true, nil
	}
	valid, _ := audit.VerifyChainIntegrity(entries)
	return valid, nil
}

// --- PKICertStore interface implementation ---

func (s *PostgresStore) StoreCertificate(ctx context.Context, rec *pkistore.CertRecord) error {
	rec.ID = uuid.New().String()
	_, err := s.pool.Exec(ctx,
		`INSERT INTO certificates (id, serial_number, cert_type, org_id, subject_cn, cert_pem, status, issued_at, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		rec.ID, rec.SerialNumber, rec.CertType, rec.OrgID, rec.SubjectCN, rec.CertPEM, rec.Status, rec.IssuedAt, rec.ExpiresAt)
	return err
}

func (s *PostgresStore) GetCertificateBySerial(ctx context.Context, serialNumber string) (*pkistore.CertRecord, error) {
	// env_id selects the issuing CA. An empty value is the org intermediate,
	// not an environment CA.
	row := s.pool.QueryRow(ctx,
		`SELECT id, serial_number, cert_type, org_id, COALESCE(env_id, ''), subject_cn, cert_pem, status, issued_at, expires_at
		 FROM certificates WHERE serial_number = $1`, serialNumber)

	var r pkistore.CertRecord
	err := row.Scan(&r.ID, &r.SerialNumber, &r.CertType, &r.OrgID, &r.EnvID, &r.SubjectCN, &r.CertPEM, &r.Status, &r.IssuedAt, &r.ExpiresAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *PostgresStore) StoreCertificateWithKey(ctx context.Context, rec *pkistore.CertRecord) error {
	rec.ID = uuid.New().String()
	_, err := s.pool.Exec(ctx,
		`INSERT INTO certificates (id, serial_number, cert_type, org_id, env_id, subject_cn, cert_pem, encrypted_private_key, status, issued_at, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		rec.ID, rec.SerialNumber, rec.CertType, rec.OrgID, nullIfEmpty(rec.EnvID), rec.SubjectCN, rec.CertPEM,
		rec.EncryptedPrivateKey, rec.Status, rec.IssuedAt, rec.ExpiresAt)
	return err
}

func (s *PostgresStore) GetCertificateBySerialWithKey(ctx context.Context, serialNumber string) (*pkistore.CertRecord, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT id, serial_number, cert_type, org_id, subject_cn, cert_pem, encrypted_private_key, status, issued_at, expires_at
		 FROM certificates WHERE serial_number = $1`, serialNumber)

	var r pkistore.CertRecord
	err := row.Scan(&r.ID, &r.SerialNumber, &r.CertType, &r.OrgID, &r.SubjectCN, &r.CertPEM,
		&r.EncryptedPrivateKey, &r.Status, &r.IssuedAt, &r.ExpiresAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func nullIfEmpty(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func (s *PostgresStore) GetOrgCA(ctx context.Context, orgID, envID string) (*pkistore.CertRecord, error) {
	query := `SELECT id, serial_number, cert_type, org_id, COALESCE(env_id, ''), subject_cn, cert_pem, encrypted_private_key, status, issued_at, expires_at
		 FROM certificates
		 WHERE org_id = $1 AND cert_type = 'org_intermediate_ca' AND status = 'active'`
	args := []any{orgID}
	if envID == "" {
		query += ` AND env_id IS NULL`
	} else {
		query += ` AND env_id = $2`
		args = append(args, envID)
	}
	query += ` ORDER BY created_at DESC LIMIT 1`
	row := s.pool.QueryRow(ctx, query, args...)

	var r pkistore.CertRecord
	err := row.Scan(&r.ID, &r.SerialNumber, &r.CertType, &r.OrgID, &r.EnvID, &r.SubjectCN, &r.CertPEM,
		&r.EncryptedPrivateKey, &r.Status, &r.IssuedAt, &r.ExpiresAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ListOrgIntermediateCAs returns every org-level intermediate CA row that still
// has an encrypted private key, including revoked and pending rows left after
// rotation. Environment CAs (env_id set) are omitted.
func (s *PostgresStore) ListOrgIntermediateCAs(ctx context.Context, orgID string) ([]*pkistore.CertRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, serial_number, cert_type, org_id, COALESCE(env_id, ''), subject_cn, cert_pem, encrypted_private_key, status, issued_at, expires_at
		FROM certificates
		WHERE org_id = $1
		  AND cert_type = 'org_intermediate_ca'
		  AND env_id IS NULL
		  AND encrypted_private_key IS NOT NULL
		  AND octet_length(encrypted_private_key) > 0
		ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*pkistore.CertRecord
	for rows.Next() {
		var r pkistore.CertRecord
		if err := rows.Scan(&r.ID, &r.SerialNumber, &r.CertType, &r.OrgID, &r.EnvID, &r.SubjectCN, &r.CertPEM,
			&r.EncryptedPrivateKey, &r.Status, &r.IssuedAt, &r.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// AcquireOrgCABootstrapLock holds a PostgreSQL advisory lock on a dedicated
// connection until release is called. It prevents concurrent replicas from
// creating different active CA keys for the same organization.
func (s *PostgresStore) AcquireOrgCABootstrapLock(ctx context.Context, orgID string) (func(), error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire Org CA bootstrap connection: %w", err)
	}
	if _, err := conn.Exec(ctx,
		`SELECT pg_advisory_lock(hashtextextended('minikms:org-ca:' || $1, 0))`, orgID); err != nil {
		conn.Release()
		return nil, fmt.Errorf("acquire Org CA bootstrap lock: %w", err)
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = conn.Exec(releaseCtx,
				`SELECT pg_advisory_unlock(hashtextextended('minikms:org-ca:' || $1, 0))`, orgID)
			conn.Release()
		})
	}
	return release, nil
}

func (s *PostgresStore) GetPendingOrgCA(ctx context.Context, orgID string) (*pkistore.CertRecord, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT id, serial_number, cert_type, org_id, COALESCE(env_id, ''), subject_cn, cert_pem, encrypted_private_key, status, issued_at, expires_at
		 FROM certificates
		 WHERE org_id = $1 AND cert_type = 'org_intermediate_ca' AND status = 'pending' AND env_id IS NULL
		 ORDER BY created_at DESC LIMIT 1`, orgID)
	var r pkistore.CertRecord
	err := row.Scan(&r.ID, &r.SerialNumber, &r.CertType, &r.OrgID, &r.EnvID, &r.SubjectCN, &r.CertPEM,
		&r.EncryptedPrivateKey, &r.Status, &r.IssuedAt, &r.ExpiresAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *PostgresStore) ActivatePendingOrgCA(ctx context.Context, orgID, newSerial, certPEM string, encryptedKey []byte) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE certificates
		 SET serial_number = $1, cert_pem = $2, encrypted_private_key = $3, status = 'active'
		 WHERE org_id = $4 AND cert_type = 'org_intermediate_ca' AND status = 'pending' AND env_id IS NULL`,
		newSerial, certPEM, encryptedKey, orgID)
	return err
}

func (s *PostgresStore) UpdateCertificateStatus(ctx context.Context, serialNumber, status string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE certificates SET status = $1 WHERE serial_number = $2`,
		status, serialNumber)
	return err
}

// RevokeCertificate marks the certificate revoked, inserts the CRL row, and
// revokes token_registry sessions for that serial in one transaction.
func (s *PostgresStore) RevokeCertificate(ctx context.Context, serialNumber string, entry *pkistore.CRLEntryRecord) error {
	if serialNumber == "" || entry == nil || entry.CertSerial != serialNumber {
		return fmt.Errorf("certificate serial is required")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx,
		`UPDATE certificates SET status = 'revoked' WHERE serial_number = $1`,
		serialNumber)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("certificate not found")
	}

	if _, err := tx.Exec(ctx,
		`INSERT INTO crl_entries (id, cert_serial, issuer_serial, revoked_at, reason, crl_number, is_delta)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		uuid.New().String(), entry.CertSerial, entry.IssuerSerial, entry.RevokedAt, entry.Reason, entry.CRLNumber, entry.IsDelta); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx,
		`UPDATE token_registry
		 SET revoked = true
		 WHERE cert_serial = $1 AND revoked = false`,
		serialNumber); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) InsertCRLEntry(ctx context.Context, entry *pkistore.CRLEntryRecord) error {
	id := uuid.New().String()
	_, err := s.pool.Exec(ctx,
		`INSERT INTO crl_entries (id, cert_serial, issuer_serial, revoked_at, reason, crl_number, is_delta)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		id, entry.CertSerial, entry.IssuerSerial, entry.RevokedAt, entry.Reason, entry.CRLNumber, entry.IsDelta)
	return err
}

func (s *PostgresStore) GetCRLEntries(ctx context.Context, issuerSerial string) ([]pkistore.CRLEntryRecord, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT cert_serial, issuer_serial, revoked_at, reason, crl_number, is_delta
		 FROM crl_entries WHERE issuer_serial = $1 ORDER BY revoked_at`, issuerSerial)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []pkistore.CRLEntryRecord
	for rows.Next() {
		var e pkistore.CRLEntryRecord
		if err := rows.Scan(&e.CertSerial, &e.IssuerSerial, &e.RevokedAt, &e.Reason, &e.CRLNumber, &e.IsDelta); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

func (s *PostgresStore) GetNextCRLNumber(ctx context.Context, issuerSerial string) (int64, error) {
	var maxNum *int64
	err := s.pool.QueryRow(ctx,
		`SELECT MAX(crl_number) FROM crl_entries WHERE issuer_serial = $1`, issuerSerial).Scan(&maxNum)
	if err != nil {
		return 1, nil
	}
	if maxNum == nil {
		return 1, nil
	}
	return *maxNum + 1, nil
}

func (s *PostgresStore) GetCertRevocationEntry(ctx context.Context, serialNumber string) (*pkistore.CRLEntryRecord, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT cert_serial, issuer_serial, revoked_at, reason, crl_number, is_delta
		 FROM crl_entries WHERE cert_serial = $1 LIMIT 1`, serialNumber)

	var e pkistore.CRLEntryRecord
	err := row.Scan(&e.CertSerial, &e.IssuerSerial, &e.RevokedAt, &e.Reason, &e.CRLNumber, &e.IsDelta)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// --- VaultStore interface implementation ---

// WriteVaultEntry inserts a new version of a vault entry.
// Version allocation and the insert run in one transaction under the same
// advisory lock used by CommitMigratedVaultEntry.
func (s *PostgresStore) WriteVaultEntry(ctx context.Context, entry *VaultEntry) error {
	if entry == nil {
		return fmt.Errorf("vault entry is required")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockVaultKey(ctx, tx, entry.OrgID, entry.ScopeID, entry.EntryType, entry.Key, entry.EnvTypeID); err != nil {
		return err
	}

	var id string
	var newVersion int
	err = tx.QueryRow(ctx, `
		INSERT INTO vault_entries (
			org_id, scope_id, entry_type, key, env_type_id,
			encrypted_value, key_version_id, version, created_by
		)
		SELECT $1, $2, $3, $4, $5, $6, $7,
			COALESCE((
				SELECT MAX(version) FROM vault_entries
				WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4
				  AND env_type_id IS NOT DISTINCT FROM $5
			), 0) + 1,
			$8
		RETURNING id, version`,
		entry.OrgID, entry.ScopeID, entry.EntryType, entry.Key, entry.EnvTypeID,
		entry.EncryptedValue, entry.KeyVersionID, entry.CreatedBy,
	).Scan(&id, &newVersion)
	if err != nil {
		return err
	}
	entry.ID = id
	entry.Version = newVersion
	return tx.Commit(ctx)
}

// CommitMigratedVaultEntry inserts a rewritten vault version only when source
// is still the latest live row. Version allocation and the live-status check
// run in one transaction under an advisory lock.
func (s *PostgresStore) CommitMigratedVaultEntry(ctx context.Context, source, migrated *VaultEntry) error {
	if source == nil || migrated == nil {
		return fmt.Errorf("source and migrated vault entries are required")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockVaultKey(ctx, tx, source.OrgID, source.ScopeID, source.EntryType, source.Key, source.EnvTypeID); err != nil {
		return err
	}

	rows, err := tx.Query(ctx, `
		SELECT version, deleted_at, destroyed
		FROM vault_entries
		WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4
		  AND env_type_id IS NOT DISTINCT FROM $5
		FOR UPDATE`,
		source.OrgID, source.ScopeID, source.EntryType, source.Key, source.EnvTypeID)
	if err != nil {
		return err
	}
	foundSourceLive := false
	for rows.Next() {
		var version int
		var deletedAt *time.Time
		var destroyed bool
		if err := rows.Scan(&version, &deletedAt, &destroyed); err != nil {
			rows.Close()
			return err
		}
		if version == source.Version && deletedAt == nil && !destroyed {
			foundSourceLive = true
		}
	}
	closeErr := rows.Err()
	rows.Close()
	if closeErr != nil {
		return closeErr
	}
	if !foundSourceLive {
		return ErrVaultSourceNotCurrent
	}

	keyVersionID := migrated.KeyVersionID
	if keyVersionID == "" {
		keyVersionID = source.KeyVersionID
	}
	createdBy := migrated.CreatedBy

	var newVersion int
	err = tx.QueryRow(ctx, `
		INSERT INTO vault_entries (
			org_id, scope_id, entry_type, key, env_type_id,
			encrypted_value, key_version_id, version, created_by
		)
		SELECT $1, $2, $3, $4, $5, $6, $7,
			COALESCE((
				SELECT MAX(version) FROM vault_entries
				WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4
				  AND env_type_id IS NOT DISTINCT FROM $5
			), 0) + 1,
			$8
		WHERE EXISTS (
			SELECT 1 FROM vault_entries
			WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4
			  AND env_type_id IS NOT DISTINCT FROM $5
			  AND version = $9
			  AND destroyed = FALSE AND deleted_at IS NULL
		)
		AND NOT EXISTS (
			SELECT 1 FROM vault_entries
			WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4
			  AND env_type_id IS NOT DISTINCT FROM $5
			  AND destroyed = FALSE AND deleted_at IS NULL
			  AND version > $9
		)
		RETURNING version`,
		source.OrgID, source.ScopeID, source.EntryType, source.Key, source.EnvTypeID,
		migrated.EncryptedValue, keyVersionID, createdBy, source.Version,
	).Scan(&newVersion)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrVaultSourceNotCurrent
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVaultSourceNotCurrent
		}
		return err
	}
	return tx.Commit(ctx)
}

// RewriteVaultEntryLayer2 replaces encrypted_value on the captured live version
// in place. Historical live versions stay at their version numbers so point-in-time
// reads keep working after a hybrid backfill.
func (s *PostgresStore) RewriteVaultEntryLayer2(ctx context.Context, source, migrated *VaultEntry) error {
	if source == nil || migrated == nil {
		return fmt.Errorf("source and migrated vault entries are required")
	}
	if migrated.EncryptedValue == nil {
		return fmt.Errorf("migrated encrypted value is required")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockVaultKey(ctx, tx, source.OrgID, source.ScopeID, source.EntryType, source.Key, source.EnvTypeID); err != nil {
		return err
	}

	tag, err := tx.Exec(ctx, `
		UPDATE vault_entries
		SET encrypted_value = $1
		WHERE org_id = $2 AND scope_id = $3 AND entry_type = $4 AND key = $5
		  AND env_type_id IS NOT DISTINCT FROM $6
		  AND version = $7
		  AND destroyed = FALSE AND deleted_at IS NULL`,
		migrated.EncryptedValue, source.OrgID, source.ScopeID, source.EntryType, source.Key,
		source.EnvTypeID, source.Version)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrVaultSourceNotLive
	}
	return tx.Commit(ctx)
}

// GetLatestVaultEntry returns the latest non-deleted, non-destroyed version of a vault entry.
func (s *PostgresStore) GetLatestVaultEntry(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string) (*VaultEntry, error) {
	var row pgx.Row
	if envTypeID != nil {
		row = s.pool.QueryRow(ctx,
			`SELECT id, org_id, scope_id, entry_type, key, env_type_id, encrypted_value, key_version_id, version, created_at, deleted_at, destroyed, created_by
			 FROM vault_entries
			 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id = $5
			   AND destroyed = FALSE AND deleted_at IS NULL
			 ORDER BY version DESC LIMIT 1`,
			orgID, scopeID, entryType, key, *envTypeID)
	} else {
		row = s.pool.QueryRow(ctx,
			`SELECT id, org_id, scope_id, entry_type, key, env_type_id, encrypted_value, key_version_id, version, created_at, deleted_at, destroyed, created_by
			 FROM vault_entries
			 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id IS NULL
			   AND destroyed = FALSE AND deleted_at IS NULL
			 ORDER BY version DESC LIMIT 1`,
			orgID, scopeID, entryType, key)
	}

	var e VaultEntry
	err := row.Scan(&e.ID, &e.OrgID, &e.ScopeID, &e.EntryType, &e.Key, &e.EnvTypeID,
		&e.EncryptedValue, &e.KeyVersionID, &e.Version, &e.CreatedAt, &e.DeletedAt, &e.Destroyed, &e.CreatedBy)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// GetLatestVaultEntriesByKeys returns the latest live version of each requested key.
// One statement covers the whole batch. Missing keys are omitted.
func (s *PostgresStore) GetLatestVaultEntriesByKeys(ctx context.Context, orgID, scopeID, entryType string, envTypeID *string, keys []string) ([]*VaultEntry, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	query := `SELECT DISTINCT ON (key)
			id, org_id, scope_id, entry_type, key, env_type_id, encrypted_value,
			key_version_id, version, created_at, deleted_at, destroyed, created_by
		 FROM vault_entries
		 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = ANY($4)
		   AND destroyed = FALSE AND deleted_at IS NULL`
	args := []any{orgID, scopeID, entryType, keys}
	if envTypeID != nil {
		query += ` AND env_type_id = $5`
		args = append(args, *envTypeID)
	} else {
		query += ` AND env_type_id IS NULL`
	}
	query += ` ORDER BY key, version DESC`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []*VaultEntry
	for rows.Next() {
		var e VaultEntry
		if err := rows.Scan(&e.ID, &e.OrgID, &e.ScopeID, &e.EntryType, &e.Key, &e.EnvTypeID,
			&e.EncryptedValue, &e.KeyVersionID, &e.Version, &e.CreatedAt, &e.DeletedAt, &e.Destroyed, &e.CreatedBy); err != nil {
			return nil, err
		}
		entries = append(entries, &e)
	}
	return entries, rows.Err()
}

// GetVaultEntryVersion returns a specific version of a vault entry.
func (s *PostgresStore) GetVaultEntryVersion(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string, version int) (*VaultEntry, error) {
	var row pgx.Row
	if envTypeID != nil {
		row = s.pool.QueryRow(ctx,
			`SELECT id, org_id, scope_id, entry_type, key, env_type_id, encrypted_value, key_version_id, version, created_at, deleted_at, destroyed, created_by
			 FROM vault_entries
			 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id = $5 AND version = $6
			   AND destroyed = FALSE`,
			orgID, scopeID, entryType, key, *envTypeID, version)
	} else {
		row = s.pool.QueryRow(ctx,
			`SELECT id, org_id, scope_id, entry_type, key, env_type_id, encrypted_value, key_version_id, version, created_at, deleted_at, destroyed, created_by
			 FROM vault_entries
			 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id IS NULL AND version = $5
			   AND destroyed = FALSE`,
			orgID, scopeID, entryType, key, version)
	}

	var e VaultEntry
	err := row.Scan(&e.ID, &e.OrgID, &e.ScopeID, &e.EntryType, &e.Key, &e.EnvTypeID,
		&e.EncryptedValue, &e.KeyVersionID, &e.Version, &e.CreatedAt, &e.DeletedAt, &e.Destroyed, &e.CreatedBy)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// GetNextVaultVersion returns the next version number for a vault entry.
// The advisory lock matches WriteVaultEntry and CommitMigratedVaultEntry.
func (s *PostgresStore) GetNextVaultVersion(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockVaultKey(ctx, tx, orgID, scopeID, entryType, key, envTypeID); err != nil {
		return 0, err
	}

	var maxVersion *int
	err = tx.QueryRow(ctx,
		`SELECT MAX(version) FROM vault_entries
		 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4
		   AND env_type_id IS NOT DISTINCT FROM $5`,
		orgID, scopeID, entryType, key, envTypeID).Scan(&maxVersion)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	if maxVersion == nil {
		return 1, nil
	}
	return *maxVersion + 1, nil
}

// SoftDeleteVaultEntry marks a vault entry as deleted (recoverable).
func (s *PostgresStore) SoftDeleteVaultEntry(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string) error {
	var err error
	if envTypeID != nil {
		_, err = s.pool.Exec(ctx,
			`UPDATE vault_entries SET deleted_at = NOW()
			 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id = $5
			   AND destroyed = FALSE AND deleted_at IS NULL`,
			orgID, scopeID, entryType, key, *envTypeID)
	} else {
		_, err = s.pool.Exec(ctx,
			`UPDATE vault_entries SET deleted_at = NOW()
			 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id IS NULL
			   AND destroyed = FALSE AND deleted_at IS NULL`,
			orgID, scopeID, entryType, key)
	}
	return err
}

// DestroyVaultEntry permanently deletes vault entry versions.
// If version is 0, destroys all versions. When envTypeID is omitted, a
// version-specific destroy also destroys rows recorded in
// vault_entry_dedup_map as reassigned from that original version.
func (s *PostgresStore) DestroyVaultEntry(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string, version int) (int, error) {
	var result int64
	var err error

	if version == 0 {
		// Destroy all versions
		if envTypeID != nil {
			tag, e := s.pool.Exec(ctx,
				`UPDATE vault_entries SET destroyed = TRUE, encrypted_value = '\x00'
				 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id = $5
				   AND destroyed = FALSE`,
				orgID, scopeID, entryType, key, *envTypeID)
			result = tag.RowsAffected()
			err = e
		} else {
			tag, e := s.pool.Exec(ctx,
				`UPDATE vault_entries SET destroyed = TRUE, encrypted_value = '\x00'
				 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id IS NULL
				   AND destroyed = FALSE`,
				orgID, scopeID, entryType, key)
			result = tag.RowsAffected()
			err = e
		}
	} else {
		// Destroy specific version
		if envTypeID != nil {
			tag, e := s.pool.Exec(ctx,
				`UPDATE vault_entries SET destroyed = TRUE, encrypted_value = '\x00'
				 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id = $5 AND version = $6
				   AND destroyed = FALSE`,
				orgID, scopeID, entryType, key, *envTypeID, version)
			result = tag.RowsAffected()
			err = e
		} else {
			tx, e := s.pool.Begin(ctx)
			if e != nil {
				return 0, e
			}
			defer func() { _ = tx.Rollback(ctx) }()
			tag, e := tx.Exec(ctx,
				`UPDATE vault_entries SET destroyed = TRUE, encrypted_value = '\x00'
				 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4
				   AND env_type_id IS NULL AND destroyed = FALSE
				   AND (
				     version = $5
				     OR version IN (
				       SELECT reassigned_version FROM vault_entry_dedup_map
				       WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4
				         AND original_version = $5
				     )
				   )`,
				orgID, scopeID, entryType, key, version)
			result = tag.RowsAffected()
			err = e
			if err != nil {
				return 0, err
			}
			if err = tx.Commit(ctx); err != nil {
				return 0, err
			}
		}
	}

	if err != nil {
		return 0, err
	}
	return int(result), nil
}

// ListVaultEntries returns all active keys within a scope.
func (s *PostgresStore) ListVaultEntries(ctx context.Context, orgID, scopeID, entryType string, envTypeID *string) ([]VaultListItem, error) {
	var rows pgx.Rows
	var err error
	if envTypeID != nil {
		rows, err = s.pool.Query(ctx,
			`SELECT key, MAX(version) as latest_version, MIN(created_at) as created_at, MAX(created_at) as updated_at
			 FROM vault_entries
			 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND env_type_id = $4
			   AND destroyed = FALSE AND deleted_at IS NULL
			 GROUP BY key
			 ORDER BY key`,
			orgID, scopeID, entryType, *envTypeID)
	} else {
		rows, err = s.pool.Query(ctx,
			`SELECT key, MAX(version) as latest_version, MIN(created_at) as created_at, MAX(created_at) as updated_at
			 FROM vault_entries
			 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND env_type_id IS NULL
			   AND destroyed = FALSE AND deleted_at IS NULL
			 GROUP BY key
			 ORDER BY key`,
			orgID, scopeID, entryType)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []VaultListItem
	for rows.Next() {
		var item VaultListItem
		if err := rows.Scan(&item.Key, &item.LatestVersion, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// GetVaultEntryHistory returns all versions of a vault entry (for history).
func (s *PostgresStore) GetVaultEntryHistory(ctx context.Context, orgID, scopeID, entryType, key string, envTypeID *string) ([]*VaultEntry, error) {
	var rows pgx.Rows
	var err error
	if envTypeID != nil {
		rows, err = s.pool.Query(ctx,
			`SELECT id, org_id, scope_id, entry_type, key, env_type_id, key_version_id, version, created_at, deleted_at, destroyed, created_by
			 FROM vault_entries
			 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id = $5
			 ORDER BY version DESC`,
			orgID, scopeID, entryType, key, *envTypeID)
	} else {
		rows, err = s.pool.Query(ctx,
			`SELECT id, org_id, scope_id, entry_type, key, env_type_id, key_version_id, version, created_at, deleted_at, destroyed, created_by
			 FROM vault_entries
			 WHERE org_id = $1 AND scope_id = $2 AND entry_type = $3 AND key = $4 AND env_type_id IS NULL
			 ORDER BY version DESC`,
			orgID, scopeID, entryType, key)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []*VaultEntry
	for rows.Next() {
		var e VaultEntry
		if err := rows.Scan(&e.ID, &e.OrgID, &e.ScopeID, &e.EntryType, &e.Key, &e.EnvTypeID,
			&e.KeyVersionID, &e.Version, &e.CreatedAt, &e.DeletedAt, &e.Destroyed, &e.CreatedBy); err != nil {
			return nil, err
		}
		entries = append(entries, &e)
	}
	return entries, rows.Err()
}

// --- OrgCAWrapStore interface implementation ---

func (s *PostgresStore) StoreOrgCAWrap(ctx context.Context, record *keys.OrgCAWrapRecord) error {
	record.ID = uuid.New().String()
	_, err := s.pool.Exec(ctx,
		`INSERT INTO org_ca_wraps (id, org_id, member_id, cert_serial, ephemeral_pub, wrapped_key, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		record.ID, record.OrgID, record.MemberID, record.CertSerial,
		record.EphemeralPub, record.WrappedKey, record.CreatedAt)
	return err
}

func (s *PostgresStore) GetOrgCAWrap(ctx context.Context, orgID, memberID string) (*keys.OrgCAWrapRecord, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT id, org_id, member_id, cert_serial, ephemeral_pub, wrapped_key, created_at, revoked_at
		 FROM org_ca_wraps
		 WHERE org_id = $1 AND member_id = $2 AND revoked_at IS NULL
		 LIMIT 1`, orgID, memberID)

	var r keys.OrgCAWrapRecord
	err := row.Scan(&r.ID, &r.OrgID, &r.MemberID, &r.CertSerial,
		&r.EphemeralPub, &r.WrappedKey, &r.CreatedAt, &r.RevokedAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *PostgresStore) GetOrgCAWraps(ctx context.Context, orgID string) ([]*keys.OrgCAWrapRecord, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, org_id, member_id, cert_serial, ephemeral_pub, wrapped_key, created_at, revoked_at
		 FROM org_ca_wraps
		 WHERE org_id = $1 AND revoked_at IS NULL`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []*keys.OrgCAWrapRecord
	for rows.Next() {
		var r keys.OrgCAWrapRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.MemberID, &r.CertSerial,
			&r.EphemeralPub, &r.WrappedKey, &r.CreatedAt, &r.RevokedAt); err != nil {
			return nil, err
		}
		records = append(records, &r)
	}
	return records, rows.Err()
}

func (s *PostgresStore) RevokeOrgCAWrap(ctx context.Context, orgID, memberID string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE org_ca_wraps SET revoked_at = NOW()
		 WHERE org_id = $1 AND member_id = $2 AND revoked_at IS NULL`,
		orgID, memberID)
	return err
}

func (s *PostgresStore) GetOrgWrapKey(ctx context.Context, orgID string) (*keys.OrgWrapKeyRecord, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT org_id, suite, public_key, encrypted_private_key, created_at
		 FROM org_wrap_keys WHERE org_id = $1`, orgID)
	var rec keys.OrgWrapKeyRecord
	var suite int16
	err := row.Scan(&rec.OrgID, &suite, &rec.PublicKey, &rec.EncryptedPrivateKey, &rec.CreatedAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec.Suite = uint16(suite)
	return &rec, nil
}

func (s *PostgresStore) InsertOrgWrapKey(ctx context.Context, rec *keys.OrgWrapKeyRecord) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO org_wrap_keys (org_id, suite, public_key, encrypted_private_key, created_at)
		 VALUES ($1, $2, $3, $4, $5)`,
		rec.OrgID, int16(rec.Suite), rec.PublicKey, rec.EncryptedPrivateKey, rec.CreatedAt)
	return err
}

func (s *PostgresStore) ListLatestVaultEntries(ctx context.Context) ([]*VaultEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (org_id, scope_id, entry_type, key, env_type_id)
			id, org_id, scope_id, entry_type, key, env_type_id, encrypted_value,
			key_version_id, version, created_at, deleted_at, destroyed, created_by
		FROM vault_entries
		WHERE destroyed = FALSE AND deleted_at IS NULL
		ORDER BY org_id, scope_id, entry_type, key, env_type_id, version DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*VaultEntry
	for rows.Next() {
		var e VaultEntry
		if err := rows.Scan(&e.ID, &e.OrgID, &e.ScopeID, &e.EntryType, &e.Key, &e.EnvTypeID,
			&e.EncryptedValue, &e.KeyVersionID, &e.Version, &e.CreatedAt, &e.DeletedAt,
			&e.Destroyed, &e.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// ListLiveVaultEntries returns every live vault row, including non-latest versions.
func (s *PostgresStore) ListLiveVaultEntries(ctx context.Context) ([]*VaultEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, scope_id, entry_type, key, env_type_id, encrypted_value,
			key_version_id, version, created_at, deleted_at, destroyed, created_by
		FROM vault_entries
		WHERE destroyed = FALSE AND deleted_at IS NULL
		ORDER BY org_id, scope_id, entry_type, key, env_type_id, version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*VaultEntry
	for rows.Next() {
		var e VaultEntry
		if err := rows.Scan(&e.ID, &e.OrgID, &e.ScopeID, &e.EntryType, &e.Key, &e.EnvTypeID,
			&e.EncryptedValue, &e.KeyVersionID, &e.Version, &e.CreatedAt, &e.DeletedAt,
			&e.Destroyed, &e.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// CountVaultEntries returns live, soft-deleted, and destroyed vault row counts.
func (s *PostgresStore) CountVaultEntries(ctx context.Context) (VaultRowCounts, error) {
	var c VaultRowCounts
	err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE destroyed = FALSE AND deleted_at IS NULL),
			COUNT(*) FILTER (WHERE destroyed = FALSE AND deleted_at IS NOT NULL),
			COUNT(*) FILTER (WHERE destroyed = TRUE)
		FROM vault_entries`).Scan(&c.Live, &c.Deleted, &c.Destroyed)
	return c, err
}

// --- OrgSecurityPolicy interface implementation ---

func (s *PostgresStore) GetOrgSecurityPolicy(ctx context.Context, orgID string) (*OrgSecurityPolicy, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT org_id, require_byok, session_duration_sec, max_session_tokens, require_mfa_for_admin, shamir_threshold, shamir_total_shares
		 FROM org_security_policy WHERE org_id = $1`, orgID)

	var p OrgSecurityPolicy
	err := row.Scan(&p.OrgID, &p.RequireBYOK, &p.SessionDurationSec, &p.MaxSessionTokens,
		&p.RequireMFAForAdmin, &p.ShamirThreshold, &p.ShamirTotalShares)
	if err == pgx.ErrNoRows {
		// Return defaults
		return &OrgSecurityPolicy{
			OrgID:              orgID,
			RequireBYOK:        false,
			SessionDurationSec: 28800,
			MaxSessionTokens:   10,
			RequireMFAForAdmin: true,
			ShamirThreshold:    3,
			ShamirTotalShares:  5,
		}, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *PostgresStore) UpsertOrgSecurityPolicy(ctx context.Context, policy *OrgSecurityPolicy) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO org_security_policy (org_id, require_byok, session_duration_sec, max_session_tokens, require_mfa_for_admin, shamir_threshold, shamir_total_shares, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
		 ON CONFLICT (org_id) DO UPDATE SET
		   require_byok = EXCLUDED.require_byok,
		   session_duration_sec = EXCLUDED.session_duration_sec,
		   max_session_tokens = EXCLUDED.max_session_tokens,
		   require_mfa_for_admin = EXCLUDED.require_mfa_for_admin,
		   shamir_threshold = EXCLUDED.shamir_threshold,
		   shamir_total_shares = EXCLUDED.shamir_total_shares,
		   updated_at = NOW()`,
		policy.OrgID, policy.RequireBYOK, policy.SessionDurationSec, policy.MaxSessionTokens,
		policy.RequireMFAForAdmin, policy.ShamirThreshold, policy.ShamirTotalShares)
	return err
}

// --- Extended TokenRegistry for session tokens ---

// GetTokensBySubject returns unexpired tokens for a subject in one org.
// token_registry has no org column; the minting certificate supplies it.
// Revoked unexpired rows are included so ListSessions can report them.
func (s *PostgresStore) GetTokensBySubject(ctx context.Context, orgID, subjectHash string) ([]*auth.TokenEntry, error) {
	if orgID == "" || subjectHash == "" {
		return nil, fmt.Errorf("org_id and subject_hash are required")
	}
	rows, err := s.pool.Query(ctx,
		`SELECT t.jti, t.subject_hash, t.jwt_hash, t.issued_at, t.expires_at, t.revoked
		 FROM token_registry t
		 INNER JOIN certificates c ON c.serial_number = t.cert_serial
		 WHERE c.org_id = $1
		   AND t.subject_hash = $2
		   AND t.expires_at > NOW()
		 ORDER BY t.issued_at DESC`, orgID, subjectHash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []*auth.TokenEntry
	for rows.Next() {
		var e auth.TokenEntry
		if err := rows.Scan(&e.JTI, &e.SubjectHash, &e.JWTHash, &e.IssuedAt, &e.ExpiresAt, &e.Revoked); err != nil {
			return nil, err
		}
		entries = append(entries, &e)
	}
	return entries, rows.Err()
}

// RevokeTokensBySubject revokes unexpired tokens for a subject in one org.
// token_registry has no org column; the minting certificate supplies it.
func (s *PostgresStore) RevokeTokensBySubject(ctx context.Context, orgID, subjectHash string) (int, error) {
	if orgID == "" || subjectHash == "" {
		return 0, fmt.Errorf("org_id and subject_hash are required")
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE token_registry AS t
		 SET revoked = TRUE
		 FROM certificates AS c
		 WHERE t.cert_serial = c.serial_number
		   AND c.org_id = $1
		   AND t.subject_hash = $2
		   AND t.revoked = FALSE
		   AND t.expires_at > NOW()`,
		orgID, subjectHash)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// RevokeTokensBySubjectExcept revokes unexpired tokens for a subject in one org
// except keepJTI. An empty keepJTI revokes the full subject set.
func (s *PostgresStore) RevokeTokensBySubjectExcept(ctx context.Context, orgID, subjectHash, keepJTI string) (int, error) {
	if keepJTI == "" {
		return s.RevokeTokensBySubject(ctx, orgID, subjectHash)
	}
	if orgID == "" || subjectHash == "" {
		return 0, fmt.Errorf("org_id and subject_hash are required")
	}
	tag, err := s.pool.Exec(ctx, revokeTokensBySubjectExceptSQL, orgID, subjectHash, keepJTI)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// RevokeTokensBySubjectKeepNewest revokes unexpired tokens for a subject in one
// org until at most keep live tokens remain. keepJTI is retained only when it
// is still live. Oldest live tokens are revoked first.
func (s *PostgresStore) RevokeTokensBySubjectKeepNewest(ctx context.Context, orgID, subjectHash, keepJTI string, keep int) (int, error) {
	if keep < 1 {
		keep = 1
	}
	if keepJTI == "" {
		if keep == 1 {
			return s.RevokeTokensBySubject(ctx, orgID, subjectHash)
		}
		return 0, fmt.Errorf("keep_jti is required")
	}
	if orgID == "" || subjectHash == "" {
		return 0, fmt.Errorf("org_id and subject_hash are required")
	}
	tag, err := s.pool.Exec(ctx, revokeTokensBySubjectKeepNewestSQL, orgID, subjectHash, keepJTI, keep)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// PersistAndRetainMachineSession inserts entry and enforces the live-token cap
// for subjectHash in one transaction. An advisory lock on org+subject serializes
// overlapping issuances across replicas. extraSubjectHashes are fully revoked
// in the same transaction (legacy encodings). Any error rolls back the insert
// and leaves preexisting live tokens unchanged. A successful call never leaves
// keepJTI revoked.
//
// Mixed-version issuers that still call StoreToken do not take this lock, so a
// base replica can insert a legacy-subject credential after a head sweep.
// Drain old issuers before treating rotation as complete. A rollback to the
// previous issuer must separately revoke length-prefixed head credentials
// (workload.v2: today; also the 981d7d14 workload: length-prefixed form);
// base rotation only targets the released app-only subject hash.
func (s *PostgresStore) PersistAndRetainMachineSession(ctx context.Context, orgID, subjectHash string, entry *auth.TokenEntry, keep int, extraSubjectHashes []string) error {
	if orgID == "" || subjectHash == "" || entry == nil || entry.JTI == "" {
		return fmt.Errorf("machine session persist fields are required")
	}
	if keep < 1 {
		keep = 1
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	for _, h := range uniqueSortedHashes(subjectHash, extraSubjectHashes) {
		if _, err := tx.Exec(ctx, machineSessionAdvisoryLockSQL, orgID, h); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(ctx, insertTokenRegistrySQL,
		entry.JTI, entry.SubjectHash, entry.JWTHash, entry.IssuedAt, entry.ExpiresAt, entry.Revoked, entry.CertSerial, entry.Scopes); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, revokeTokensBySubjectKeepNewestSQL, orgID, subjectHash, entry.JTI, keep); err != nil {
		return err
	}

	seen := map[string]struct{}{subjectHash: {}}
	extras := append([]string(nil), extraSubjectHashes...)
	sort.Strings(extras)
	for _, h := range extras {
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		if _, err := tx.Exec(ctx, revokeTokensBySubjectExceptSQL, orgID, h, entry.JTI); err != nil {
			return err
		}
	}

	var revoked bool
	err = tx.QueryRow(ctx, machineSessionReplacementLiveSQL, entry.JTI).Scan(&revoked)
	if errors.Is(err, pgx.ErrNoRows) || revoked {
		return fmt.Errorf("issued machine session is no longer live")
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
