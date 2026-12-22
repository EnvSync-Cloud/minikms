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
	dryRun, confirm, err := parseFlags(nil, io.Discard)
	if err != nil || !dryRun || confirm {
		t.Fatalf("dry=%t confirm=%t err=%v", dryRun, confirm, err)
	}
	dryRun, confirm, err = parseFlags([]string{"--dry-run=false", "--confirm"}, io.Discard)
	if err != nil || dryRun || !confirm {
		t.Fatalf("dry=%t confirm=%t err=%v", dryRun, confirm, err)
	}
}

func TestParseFlagsDryRunHelp(t *testing.T) {
	var stderr bytes.Buffer
	_, _, err := parseFlags([]string{"-h"}, &stderr)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("err=%v", err)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("decrypt-only")) {
		t.Fatalf("help=%q", stderr.String())
	}
	if bytes.Contains(stderr.Bytes(), []byte("trial-encrypt")) {
		t.Fatal("help still describes trial encryption")
	}
}

func TestValidateDBTLSMode(t *testing.T) {
	if err := validateDBTLSMode("postgres://db/minikms?sslmode=verify-full"); err != nil {
		t.Fatal(err)
	}
	if err := validateDBTLSMode("postgres://db/minikms?sslmode=disable"); err != nil {
		t.Fatal(err)
	}
	err := validateDBTLSMode("postgres://user:secret@db/minikms?sslmode=prefer")
	if err == nil {
		t.Fatal("prefer was accepted")
	}
	if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "postgres://") {
		t.Fatalf("error included the connection string: %s", err.Error())
	}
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
