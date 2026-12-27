// Command minikms-backfill rewrites live classical vault layer-2 blobs to MKHW.
//
// Dry-run is the default. A real run requires MINIKMS_HYBRID_KEM_MODE=on,
// --dry-run=false, and --confirm. Every live version is rewritten in place.
// --verify classifies live rows and reports deleted/destroyed inventory without writing.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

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
	opts, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}

	hybridOn := os.Getenv("MINIKMS_HYBRID_KEM_MODE") == "on"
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

func parseFlags(args []string, stderr io.Writer) (backfill.Options, error) {
	fs := flag.NewFlagSet("minikms-backfill", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dry := fs.Bool("dry-run", true, "decrypt-only validation without writing (default true; set --dry-run=false with --confirm to commit)")
	ok := fs.Bool("confirm", false, "required with --dry-run=false to commit the backfill")
	verify := fs.Bool("verify", false, "classify live layer-2 blobs and report deleted/destroyed inventory without writing")
	hist := fs.Bool("include-historical-ca", false, "open rows sealed to a historical Org CA or another member's wrap and move them to the org-wide MKHW boundary (default false)")
	fs.Usage = func() {
		out := fs.Output()
		_, _ = fmt.Fprintf(out, "usage: minikms-backfill [--dry-run=false --confirm] [--include-historical-ca] [--verify]\n\n")
		_, _ = fmt.Fprintf(out, "Rewrites every live vault entry (all versions; deleted_at IS NULL AND destroyed = FALSE) from P-384 ECIES layer 2 to MKHW (X-Wing) in place.\n")
		_, _ = fmt.Fprintf(out, "A commit requires MINIKMS_HYBRID_KEM_MODE=on. Already-hybrid live rows are skipped. Soft-deleted and destroyed rows are not rewritten.\n")
		_, _ = fmt.Fprintf(out, "--verify is read-only, does not require hybrid mode, and reports live_mkhw / live_ecies plus deleted and destroyed counts.\n")
		_, _ = fmt.Fprintf(out, "By default only the active durable Org CA is used. Pass --include-historical-ca to recover rows sealed to a pre-rotation CA or a cross-member wrap.\n")
		_, _ = fmt.Fprintf(out, "Root key: MINIKMS_ROOT_KEY_FILE or MINIKMS_ROOT_KEY.\n")
		_, _ = fmt.Fprintf(out, "Database: MINIKMS_DB_URL\n")
		_, _ = fmt.Fprintf(out, "HKDF salt: MINIKMS_HKDF_SALT when the server sets it\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return backfill.Options{}, err
	}
	if fs.NArg() != 0 {
		return backfill.Options{}, fmt.Errorf("unexpected arguments")
	}
	return backfill.Options{DryRun: *dry, Confirm: *ok, Verify: *verify, IncludeHistoricalCA: *hist}, nil
}
