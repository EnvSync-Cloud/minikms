package store

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestApplyPoolSettings(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("postgres://localhost/minikms")
	if err != nil {
		t.Fatal(err)
	}
	applyPoolSettings(cfg, PoolSettings{
		MaxConns:         12,
		MinConns:         3,
		StatementTimeout: 30 * time.Second,
		IdleInTxTimeout:  60 * time.Second,
		ApplicationName:  "minikms",
	})
	if cfg.MaxConns != 12 || cfg.MinConns != 3 {
		t.Fatalf("pool = %d/%d, want 12/3", cfg.MaxConns, cfg.MinConns)
	}
	if cfg.ConnConfig.DefaultQueryExecMode != pgx.QueryExecModeCacheStatement {
		t.Fatalf("query mode = %v, want prepared statement cache", cfg.ConnConfig.DefaultQueryExecMode)
	}
	if cfg.ConnConfig.RuntimeParams["application_name"] != "minikms" {
		t.Fatalf("application_name = %q", cfg.ConnConfig.RuntimeParams["application_name"])
	}
	if cfg.ConnConfig.RuntimeParams["statement_timeout"] != "30000" {
		t.Fatalf("statement_timeout = %q", cfg.ConnConfig.RuntimeParams["statement_timeout"])
	}
	if cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] != "60000" {
		t.Fatalf("idle timeout = %q", cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"])
	}
}

func TestApplyPoolSettingsKeepsURLTimeout(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("postgres://localhost/minikms?statement_timeout=5000&application_name=from-url")
	if err != nil {
		t.Fatal(err)
	}
	applyPoolSettings(cfg, DefaultPoolSettings())
	if cfg.ConnConfig.RuntimeParams["statement_timeout"] != "5000" {
		t.Fatalf("statement_timeout = %q, want URL value 5000", cfg.ConnConfig.RuntimeParams["statement_timeout"])
	}
	if cfg.ConnConfig.RuntimeParams["application_name"] != "from-url" {
		t.Fatalf("application_name = %q, want from-url", cfg.ConnConfig.RuntimeParams["application_name"])
	}
	if cfg.MaxConns != 20 || cfg.MinConns != 5 {
		t.Fatalf("default pool = %d/%d", cfg.MaxConns, cfg.MinConns)
	}
}

func TestApplyPoolSettingsDisabledTimeout(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("postgres://localhost/minikms")
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultPoolSettings()
	settings.StatementTimeout = 0
	applyPoolSettings(cfg, settings)
	if _, ok := cfg.ConnConfig.RuntimeParams["statement_timeout"]; ok {
		t.Fatal("zero statement timeout was written onto the connection")
	}
}
