package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"strings"
	"testing"
)

func TestParseFlagsDefaults(t *testing.T) {
	opts, err := parseFlags(nil, io.Discard)
	if err != nil || !opts.DryRun || opts.Confirm || opts.IncludeHistoricalCA || opts.Verify {
		t.Fatalf("dry=%t confirm=%t hist=%t verify=%t err=%v", opts.DryRun, opts.Confirm, opts.IncludeHistoricalCA, opts.Verify, err)
	}
	opts, err = parseFlags([]string{"--dry-run=false", "--confirm"}, io.Discard)
	if err != nil || opts.DryRun || !opts.Confirm || opts.IncludeHistoricalCA {
		t.Fatalf("dry=%t confirm=%t hist=%t err=%v", opts.DryRun, opts.Confirm, opts.IncludeHistoricalCA, err)
	}
	opts, err = parseFlags([]string{"--include-historical-ca"}, io.Discard)
	if err != nil || !opts.DryRun || !opts.IncludeHistoricalCA {
		t.Fatalf("dry=%t hist=%t err=%v", opts.DryRun, opts.IncludeHistoricalCA, err)
	}
	opts, err = parseFlags([]string{"--verify"}, io.Discard)
	if err != nil || !opts.DryRun || !opts.Verify {
		t.Fatalf("dry=%t verify=%t err=%v", opts.DryRun, opts.Verify, err)
	}
}

func TestParseFlagsDryRunHelp(t *testing.T) {
	var stderr bytes.Buffer
	_, err := parseFlags([]string{"-h"}, &stderr)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("err=%v", err)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("decrypt-only")) {
		t.Fatalf("help=%q", stderr.String())
	}
	if bytes.Contains(stderr.Bytes(), []byte("trial-encrypt")) {
		t.Fatal("help still describes trial encryption")
	}
	if !bytes.Contains(stderr.Bytes(), []byte("include-historical-ca")) {
		t.Fatalf("help missing --include-historical-ca: %q", stderr.String())
	}
	if !bytes.Contains(stderr.Bytes(), []byte("verify")) {
		t.Fatalf("help missing --verify: %q", stderr.String())
	}
}

func TestValidateDBTLSMode(t *testing.T) {
	t.Setenv("PGSSLMODE", "")

	if err := validateDBTLSMode("postgres://db/minikms?sslmode=verify-full"); err != nil {
		t.Fatal(err)
	}
	if err := validateDBTLSMode("postgres://db/minikms?sslmode=disable"); err != nil {
		t.Fatal(err)
	}
	if err := validateDBTLSMode("host=db sslmode=verify-ca"); err != nil {
		t.Fatal(err)
	}
	err := validateDBTLSMode("postgres://user:secret@db/minikms?sslmode=prefer")
	if err == nil {
		t.Fatal("prefer was accepted")
	}
	if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "postgres://") {
		t.Fatalf("error included the connection string: %s", err.Error())
	}

	t.Run("keyword duplicate uses last value in pgx so the DSN is rejected", func(t *testing.T) {
		err := validateDBTLSMode("host=db sslmode=verify-full sslmode=prefer")
		if err == nil {
			t.Fatal("duplicate keyword sslmode was accepted")
		}
		err = validateDBTLSMode("host=db sslmode=prefer sslmode=verify-full")
		if err == nil {
			t.Fatal("duplicate keyword sslmode was accepted when the last value is verify-full")
		}
	})

	t.Run("uppercase SSLMODE is not a pgx TLS setting", func(t *testing.T) {
		if err := validateDBTLSMode("host=db SSLMODE=verify-full"); err == nil {
			t.Fatal("uppercase SSLMODE was accepted")
		}
		if err := validateDBTLSMode("postgres://db/minikms?SSLMODE=verify-full"); err == nil {
			t.Fatal("uppercase URL SSLMODE was accepted")
		}
	})

	t.Run("URL duplicate sslmode is rejected even when the first value is verify-full", func(t *testing.T) {
		err := validateDBTLSMode("postgres://user:secret@db/minikms?sslmode=verify-full&sslmode=prefer")
		if err == nil {
			t.Fatal("duplicate URL sslmode was accepted")
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "postgres://") {
			t.Fatalf("error included the connection string: %s", err.Error())
		}
		err = validateDBTLSMode("postgres://db/minikms?sslmode=prefer&sslmode=verify-full")
		if err == nil {
			t.Fatal("duplicate URL sslmode was accepted")
		}
	})

	t.Run("PGSSLMODE is the effective mode when the DSN omits sslmode", func(t *testing.T) {
		t.Setenv("PGSSLMODE", "verify-full")
		if err := validateDBTLSMode("host=db"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PGSSLMODE", "prefer")
		if err := validateDBTLSMode("host=db"); err == nil {
			t.Fatal("PGSSLMODE=prefer was accepted")
		}
		t.Setenv("PGSSLMODE", "prefer")
		if err := validateDBTLSMode("host=db sslmode=verify-full"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("unterminated quoted sslmode ending in backslash is a validation error", func(t *testing.T) {
		defer func() {
			if rec := recover(); rec != nil {
				t.Fatalf("panicked: %v", rec)
			}
		}()
		err := validateDBTLSMode("host=db sslmode='verify-full\\")
		if err == nil {
			t.Fatal("unterminated quoted sslmode was accepted")
		}
		if strings.Contains(err.Error(), "runtime error") {
			t.Fatalf("error leaked a panic: %s", err.Error())
		}
	})

	t.Run("unix socket primary with verified TCP fallback is accepted", func(t *testing.T) {
		if err := validateDBTLSMode("host=/var/run/postgresql,db sslmode=verify-full"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("unix socket primary with unverified TCP fallback is rejected", func(t *testing.T) {
		if err := validateDBTLSMode("host=/var/run/postgresql,db sslmode=prefer"); err == nil {
			t.Fatal("unix socket plus unverified TCP fallback was accepted")
		}
	})
}

func TestHandleExitCodes(t *testing.T) {
	var stderr bytes.Buffer
	if code := handle(nil, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("nil code=%d stderr=%q", code, stderr.String())
	}
	if code := handle(flag.ErrHelp, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("help code=%d stderr=%q", code, stderr.String())
	}
	err := errors.New("hybrid writes disabled")
	if code := handle(err, &stderr); code != 1 {
		t.Fatalf("code=%d", code)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("minikms-backfill:")) {
		t.Fatalf("stderr=%q", stderr.String())
	}
}
