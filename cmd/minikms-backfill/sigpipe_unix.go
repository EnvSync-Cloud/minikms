//go:build unix

package main

import (
	"os/signal"
	"syscall"
)

// ignoreSIGPIPE stops a closed stdout or stderr from killing the process.
// The write returns EPIPE so the command can still print an error.
func ignoreSIGPIPE() {
	signal.Ignore(syscall.SIGPIPE)
}
