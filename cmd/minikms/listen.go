package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/envsync-cloud/minikms/internal/config"
)

// listen opens the TCP listener and, when configured, a Unix socket listener.
// TCP is always opened. An empty Unix socket path leaves the process TCP-only.
// On failure every listener opened so far is closed.
func listen(cfg *config.Config) (net.Listener, []net.Listener, error) {
	if cfg == nil {
		return nil, nil, fmt.Errorf("config is required")
	}
	var extra []net.Listener
	if cfg.UnixSocket != "" {
		ul, err := listenUnix(cfg.UnixSocket)
		if err != nil {
			return nil, nil, err
		}
		extra = append(extra, ul)
	}
	tcp, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		for _, ln := range extra {
			_ = ln.Close()
		}
		return nil, nil, fmt.Errorf("listen %s: %w", cfg.GRPCAddr, err)
	}
	return tcp, extra, nil
}

func listenUnix(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("MINIKMS_UNIX_SOCKET must be an absolute path")
	}
	if err := prepareUnixSocket(path); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("chmod unix socket: %w", err)
	}
	return &unlinkListener{Listener: ln, path: path}, nil
}

// prepareUnixSocket removes a stale socket. A live socket or a non-socket path
// is an error so a second process cannot unlink a serving listener.
func prepareUnixSocket(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat unix socket: %w", err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("MINIKMS_UNIX_SOCKET %s exists and is not a socket", path)
	}
	conn, dialErr := net.Dial("unix", path)
	if dialErr == nil {
		_ = conn.Close()
		return fmt.Errorf("MINIKMS_UNIX_SOCKET %s is already in use", path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove stale unix socket: %w", err)
	}
	return nil
}

// unlinkListener removes the socket file after the listener closes so a restart
// does not trip over a dead inode.
type unlinkListener struct {
	net.Listener
	path string
}

func (l *unlinkListener) Close() error {
	err := l.Listener.Close()
	_ = os.Remove(l.path)
	return err
}
