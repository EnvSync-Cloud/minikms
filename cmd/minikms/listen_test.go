package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/envsync-cloud/minikms/internal/config"
)

func TestListenTCPOnly(t *testing.T) {
	tcp, extra, err := listen(&config.Config{GRPCAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	if len(extra) != 0 {
		t.Fatalf("extra listeners = %d, want 0", len(extra))
	}
	if tcp.Addr().Network() != "tcp" {
		t.Fatalf("network = %s", tcp.Addr().Network())
	}
}

func TestListenUnixBesideTCP(t *testing.T) {
	sock := shortSocketPath(t)
	tcp, extra, err := listen(&config.Config{GRPCAddr: "127.0.0.1:0", UnixSocket: sock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = tcp.Close()
		for _, ln := range extra {
			_ = ln.Close()
		}
	})
	if len(extra) != 1 || extra[0].Addr().Network() != "unix" {
		t.Fatalf("extra = %#v", extra)
	}
	info, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %o, want 660", info.Mode().Perm())
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	_, _, err = listen(&config.Config{GRPCAddr: "127.0.0.1:0", UnixSocket: sock})
	if err == nil {
		t.Fatal("second process took over a live socket")
	}
}

func TestListenUnixReplacesStaleSocket(t *testing.T) {
	sock := shortSocketPath(t)
	if err := leaveStaleSocket(t, sock); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatal(err)
	}
	tcp, extra, err := listen(&config.Config{GRPCAddr: "127.0.0.1:0", UnixSocket: sock})
	if err != nil {
		t.Fatal(err)
	}
	_ = tcp.Close()
	for _, ln := range extra {
		_ = ln.Close()
	}
}

func TestListenUnixRejectsRegularFile(t *testing.T) {
	path := filepath.Join(filepath.Dir(shortSocketPath(t)), "not-a-socket")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := listen(&config.Config{GRPCAddr: "127.0.0.1:0", UnixSocket: path})
	if err == nil {
		t.Fatal("regular file was replaced with a socket")
	}
	body, err := os.ReadFile(path)
	if err != nil || string(body) != "x" {
		t.Fatalf("file changed: %q %v", body, err)
	}
}

func shortSocketPath(t *testing.T) string {
	t.Helper()
	// Darwin's sockaddr_un sun_path is 104 bytes. t.TempDir() plus a long test
	// name exceeds that, so these tests use a short directory under /tmp.
	dir, err := os.MkdirTemp("/tmp", "mkms")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "k.sock")
}

func leaveStaleSocket(t *testing.T, path string) error {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	ul := ln.(*net.UnixListener)
	ul.SetUnlinkOnClose(false)
	return ul.Close()
}
