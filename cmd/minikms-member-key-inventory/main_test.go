package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/envsync-cloud/minikms/internal/testutil"
)

func TestRun_FlagParsing(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
	}{
		{name: "help", args: []string{"-h"}, code: 0},
		{name: "help long", args: []string{"--help"}, code: 0},
		{name: "confirm", args: []string{"--confirm"}, code: 2},
		{name: "check", args: []string{"--check"}, code: 2},
		{name: "extra arg", args: []string{"extra"}, code: 2},
		{name: "unknown flag", args: []string{"--dry-run"}, code: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("MINIKMS_ROOT_KEY", "")
			t.Setenv("MINIKMS_ROOT_KEY_FILE", "")
			t.Setenv("MINIKMS_DB_URL", "")
			var stdout, stderr bytes.Buffer
			code := run(tt.args, &stdout, &stderr)
			if code != tt.code {
				t.Fatalf("exit = %d, want %d; stderr=%s", code, tt.code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatal("stdout was not empty")
			}
			if tt.code == 0 {
				for _, phrase := range []string{
					"raw_member", "wrapped_member", "empty_member", "skipped_non_member", "failed",
					"MINIKMS_DB_URL", "MINIKMS_ROOT_KEY", "MINIKMS_HKDF_SALT", "does not update rows",
				} {
					if !strings.Contains(stderr.String(), phrase) {
						t.Fatalf("usage missing %q", phrase)
					}
				}
				return
			}
			if !strings.HasPrefix(stderr.String(), "minikms-member-key-inventory: ") {
				t.Fatal("error was not prefixed")
			}
		})
	}
}

func TestRun_MissingRootKey(t *testing.T) {
	t.Setenv("MINIKMS_ROOT_KEY", "")
	t.Setenv("MINIKMS_ROOT_KEY_FILE", "")
	t.Setenv("MINIKMS_DB_URL", "")
	var stdout, stderr bytes.Buffer
	code := run(nil, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if stdout.Len() != 0 {
		t.Fatal("stdout was not empty")
	}
	if !strings.HasPrefix(stderr.String(), "minikms-member-key-inventory: ") {
		t.Fatal("error was not prefixed")
	}
	if strings.Contains(stderr.String(), testutil.TestRootKeyHex) {
		t.Fatal("stderr included root key material")
	}
}

func TestRun_MissingDatabaseDoesNotPrintRootKey(t *testing.T) {
	t.Setenv("MINIKMS_ROOT_KEY", testutil.TestRootKeyHex)
	t.Setenv("MINIKMS_ROOT_KEY_FILE", "")
	t.Setenv("MINIKMS_DB_URL", "")
	var stdout, stderr bytes.Buffer
	code := run(nil, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	combined := stdout.String() + stderr.String()
	if strings.Contains(combined, testutil.TestRootKeyHex) {
		t.Fatal("command output included root key material")
	}
	if !strings.HasPrefix(stderr.String(), "minikms-member-key-inventory: ") {
		t.Fatal("error was not prefixed")
	}
}

func TestRun_InvalidDatabaseOmitsSecret(t *testing.T) {
	const token = "db-setting-9f3c2a"
	t.Setenv("MINIKMS_ROOT_KEY", testutil.TestRootKeyHex)
	t.Setenv("MINIKMS_ROOT_KEY_FILE", "")
	t.Setenv("MINIKMS_DB_URL", "postgresql://operator@db/minikms?sslmode=verify-full&password="+token+"&connect_timeout=not-a-duration")
	var stdout, stderr bytes.Buffer
	code := run(nil, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	combined := stdout.String() + stderr.String()
	if strings.Contains(combined, token) || strings.Contains(combined, testutil.TestRootKeyHex) || strings.Contains(combined, "password=") {
		t.Fatal("command output included database or root key material")
	}
}

func TestRun_TwoRootKeySources(t *testing.T) {
	t.Setenv("MINIKMS_ROOT_KEY", testutil.TestRootKeyHex)
	t.Setenv("MINIKMS_ROOT_KEY_FILE", "also-set")
	t.Setenv("MINIKMS_DB_URL", "")
	var stdout, stderr bytes.Buffer
	code := run(nil, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	combined := stdout.String() + stderr.String()
	if strings.Contains(combined, testutil.TestRootKeyHex) {
		t.Fatal("command output included root key material")
	}
	if stdout.Len() != 0 {
		t.Fatal("stdout was not empty")
	}
}
