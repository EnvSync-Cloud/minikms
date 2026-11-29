// Command minikms-member-key-inventory prints a counts-only, read-only
// classification of member private-key rows. It does not update rows.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/envsync-cloud/minikms/internal/memberkey"
)

func main() {
	ignoreSIGPIPE()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if err := parseArgs(args, stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		writeErr(stderr, err)
		return 2
	}

	mgr, err := memberkey.LoadRootKey(os.Getenv("MINIKMS_ROOT_KEY"), os.Getenv("MINIKMS_ROOT_KEY_FILE"))
	if err != nil {
		writeErr(stderr, err)
		return 1
	}

	ctx := context.Background()
	store, err := memberkey.NewPostgresStore(ctx, os.Getenv("MINIKMS_DB_URL"))
	if err != nil {
		writeErr(stderr, err)
		return 1
	}
	defer store.Close()

	if err := memberkey.Inventory(ctx, store, mgr, time.Time{}, stdout); err != nil {
		writeErr(stderr, err)
		return 1
	}
	return 0
}

func parseArgs(args []string, stderr io.Writer) error {
	if stderr == nil {
		stderr = io.Discard
	}
	fs := flag.NewFlagSet("minikms-member-key-inventory", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {
		out := fs.Output()
		_, _ = fmt.Fprintf(out, "usage: minikms-member-key-inventory\n\n")
		_, _ = fmt.Fprintf(out, "Print a counts-only, read-only classification of member private-key rows.\n")
		_, _ = fmt.Fprintf(out, "The command does not update rows and does not print key material.\n\n")
		_, _ = fmt.Fprintf(out, "Counts: raw_member, wrapped_member, empty_member, skipped_non_member, failed.\n\n")
		_, _ = fmt.Fprintf(out, "Database: MINIKMS_DB_URL\n")
		_, _ = fmt.Fprintf(out, "Root key: MINIKMS_ROOT_KEY or MINIKMS_ROOT_KEY_FILE (one source, same as the server)\n")
		_, _ = fmt.Fprintf(out, "HKDF salt: MINIKMS_HKDF_SALT when the server sets it\n")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.Copy(stderr, &flagBuf)
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	return nil
}

func writeErr(stderr io.Writer, err error) {
	_, _ = fmt.Fprintf(stderr, "minikms-member-key-inventory: %v\n", err)
}
