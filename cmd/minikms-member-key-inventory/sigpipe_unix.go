//go:build unix

package main

import (
	"os/signal"
	"syscall"
)

// ignoreSIGPIPE stops a closed stdout or stderr from killing the process.
// The write returns EPIPE. This command does not update rows.
func ignoreSIGPIPE() {
	signal.Ignore(syscall.SIGPIPE)
}
