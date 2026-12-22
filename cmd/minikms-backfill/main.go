// Command minikms-backfill rewrites latest classical vault layer-2 blobs to MKHW.
//
// Dry-run is the default. A real run requires MINIKMS_HYBRID_KEM_MODE=on,
// --dry-run=false, and --confirm. Historical versions are left unchanged.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/envsync-cloud/minikms/internal/backfill"
	"github.com/envsync-cloud/minikms/internal/keys"
	"github.com/envsync-cloud/minikms/internal/store"
)

func main() {
	ignoreSIGPIPE()
	os.Exit(handle(execute(os.Args[1:], os.Stdout, os.Stderr), os.Stderr))
}

func handle(err error, stderr io.Writer) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	_, _ = fmt.Fprintf(stderr, "minikms-backfill: %v\n", err)
	return 1
}

func execute(args []string, stdout, stderr io.Writer) error {
	dryRun, confirm, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}

	hybridOn := os.Getenv("MINIKMS_HYBRID_KEM_MODE") == "on"
	opts := backfill.Options{DryRun: dryRun, Confirm: confirm}
	if err := backfill.Validate(opts, hybridOn); err != nil {
		return err
	}

	rootKeyHex, err := keys.LoadRootKeyHex(os.Getenv("MINIKMS_ROOT_KEY"), os.Getenv("MINIKMS_ROOT_KEY_FILE"))
	if err != nil {
		return err
	}
	holder := keys.NewRootKeyHolder()
	if err := holder.Load(rootKeyHex); err != nil {
		return err
	}

	dbURL := os.Getenv("MINIKMS_DB_URL")
	if dbURL == "" {
		return fmt.Errorf("MINIKMS_DB_URL is required")
	}
	if err := validateDBTLSMode(dbURL); err != nil {
		return err
	}
	ctx := context.Background()
	pgStore, err := store.NewPostgresStore(ctx, dbURL)
	if err != nil {
		return err
	}
	defer pgStore.Close()

	orgKeyMgr := keys.NewOrgKeyManager(holder)
	dekMgr := keys.NewAppDEKManager(orgKeyMgr, pgStore, 1<<30)
	wrapMgr := keys.NewOrgWrapKeyManager(pgStore, orgKeyMgr)
	opts.Errors = stderr
	return backfill.NewRunner(pgStore, dekMgr, wrapMgr).Run(ctx, opts, hybridOn, stdout)
}

func validateDBTLSMode(connString string) error {
	switch sslMode(connString) {
	case "disable", "verify-ca", "verify-full":
		return nil
	default:
		return fmt.Errorf("database URL must set sslmode=verify-full or sslmode=verify-ca; sslmode=disable is allowed only on a private network")
	}
}

func sslMode(connString string) string {
	lower := strings.ToLower(connString)
	for _, part := range strings.FieldsFunc(lower, func(r rune) bool {
		return r == ' ' || r == '&' || r == '?'
	}) {
		if strings.HasPrefix(part, "sslmode=") {
			return strings.TrimPrefix(part, "sslmode=")
		}
	}
	return ""
}

func parseFlags(args []string, stderr io.Writer) (dryRun bool, confirm bool, err error) {
	fs := flag.NewFlagSet("minikms-backfill", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dry := fs.Bool("dry-run", true, "decrypt-only validation without writing (default true; set --dry-run=false with --confirm to commit)")
	ok := fs.Bool("confirm", false, "required with --dry-run=false to commit the backfill")
	fs.Usage = func() {
		out := fs.Output()
		_, _ = fmt.Fprintf(out, "usage: minikms-backfill [--dry-run=false --confirm]\n\n")
		_, _ = fmt.Fprintf(out, "Rewrites the latest live vault entry of each key from P-384 ECIES layer 2 to MKHW (X-Wing).\n")
		_, _ = fmt.Fprintf(out, "Requires MINIKMS_HYBRID_KEM_MODE=on. Already-hybrid latest versions are skipped.\n")
		_, _ = fmt.Fprintf(out, "Root key: MINIKMS_ROOT_KEY_FILE or MINIKMS_ROOT_KEY.\n")
		_, _ = fmt.Fprintf(out, "Database: MINIKMS_DB_URL\n")
		_, _ = fmt.Fprintf(out, "HKDF salt: MINIKMS_HKDF_SALT when the server sets it\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return false, false, err
	}
	if fs.NArg() != 0 {
		return false, false, fmt.Errorf("unexpected arguments")
	}
	return *dry, *ok, nil
}
