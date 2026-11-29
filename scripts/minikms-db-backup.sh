#!/usr/bin/env bash
# Dump a miniKMS Postgres database and encrypt it with gpg.
# gpg reads the passphrase from the tty (--pinentry-mode loopback).
# This script never embeds a passphrase, never writes one to a file,
# and never echoes one. It does not delete existing backups.
set +x
set -euo pipefail
umask 077

name="minikms-db-backup"

die() {
  printf '%s: %s\n' "$name" "$1" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage: minikms-db-backup.sh --output PATH [--format custom|sql]

Dump the miniKMS database in MINIKMS_DB_URL and encrypt that dump with
gpg symmetric encryption (AES256). gpg reads the passphrase from the tty
(--pinentry-mode loopback). The passphrase is not stored or echoed.

  --output PATH     Encrypted archive to create. A sibling note is written
                    to PATH.note. Both are mode 600. Existing files are
                    left untouched.
  --format FORMAT   custom (pg_dump custom format, the default) or sql
                    (plain SQL).
  -h, --help        Show this help.

The command prints a short restore plan on stdout. It does not delete
backups. Do not run it under a shell trace.

EOF
}

output=""
format="custom"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    -o|--output)
      [[ $# -ge 2 ]] || die "missing value for --output"
      output="$2"
      shift 2
      ;;
    --output=*)
      output="${1#--output=}"
      shift
      ;;
    -f|--format)
      [[ $# -ge 2 ]] || die "missing value for --format"
      format="$2"
      shift 2
      ;;
    --format=*)
      format="${1#--format=}"
      shift
      ;;
    --)
      shift
      [[ $# -eq 0 ]] || die "unexpected argument"
      break
      ;;
    -*)
      die "unknown option: $1"
      ;;
    *)
      die "unexpected argument"
      ;;
  esac
done

[[ -n "$output" ]] || die "missing --output"
[[ "$output" != -* ]] || die "--output must not start with '-'"
[[ "$output" != *$'\n'* && "$output" != *$'\r'* ]] || die "--output contains a newline"
[[ ! -d "$output" ]] || die "--output is a directory"
case "$format" in
  custom|sql) ;;
  *) die "--format must be custom or sql" ;;
esac

note="${output}.note"
out_dir=$(dirname -- "$output")
[[ -d "$out_dir" ]] || die "output directory does not exist"
[[ -w "$out_dir" ]] || die "output directory is not writable"

# Refuse before touching the database so an existing backup stays as it is.
if [[ -e "$output" || -e "$note" ]]; then
  die "refusing to overwrite ${output} or ${note}"
fi

command -v pg_dump >/dev/null 2>&1 || die "pg_dump is required"
command -v gpg >/dev/null 2>&1 || die "gpg is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"
[[ -n "${MINIKMS_DB_URL:-}" ]] || die "MINIKMS_DB_URL is required"

# Keep a password out of pg_dump's argv. /proc/pid/cmdline is world-readable.
pgpass=$(mktemp "${TMPDIR:-/tmp}/minikms-pgpass.XXXXXX")
chmod 600 "$pgpass"
trap 'rm -f "$pgpass"' EXIT
db_url=$(MINIKMS_DB_URL="$MINIKMS_DB_URL" python3 - "$pgpass" <<'PY'
import os
import sys
from urllib.parse import unquote, urlparse, urlunparse

url = os.environ["MINIKMS_DB_URL"]
pgpass_path = sys.argv[1]

def write_pgpass(host, port, database, user, password):
    if not password:
        return
    def esc(value):
        return value.replace("\\", "\\\\").replace(":", "\\:")
    line = ":".join(esc(part) for part in (host, port, database, user, password))
    with open(pgpass_path, "w", encoding="utf-8") as handle:
        handle.write(line + "\n")
    os.chmod(pgpass_path, 0o600)

if "://" in url:
    parsed = urlparse(url)
    password = unquote(parsed.password or "")
    host = parsed.hostname or ""
    port = str(parsed.port or "*")
    user = unquote(parsed.username or "")
    database = unquote(parsed.path.lstrip("/").split("?", 1)[0])
    write_pgpass(host, port, database, user, password)
    host_for_url = f"[{host}]" if ":" in host else host
    hostport = host_for_url if parsed.port is None else f"{host_for_url}:{parsed.port}"
    netloc = f"{user}@{hostport}" if user else hostport
    print(urlunparse((parsed.scheme, netloc, parsed.path, "", parsed.query, "")))
else:
    fields = {}
    for part in url.split():
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        fields[key] = value.strip("'\"")
    write_pgpass(
        fields.get("host", ""),
        fields.get("port", "*"),
        fields.get("dbname", fields.get("database", "")),
        fields.get("user", ""),
        fields.get("password", ""),
    )
    kept = [part for part in url.split() if not part.startswith("password=")]
    print(" ".join(kept))
PY
)
if [[ -s "$pgpass" ]]; then
  export PGPASSFILE="$pgpass"
fi

# The passphrase prompt uses the controlling terminal, not the dump stream.
if [[ -z "${GPG_TTY:-}" ]]; then
  GPG_TTY=$(tty < /dev/tty) || die "a tty is required so the passphrase can be typed"
  export GPG_TTY
fi
: < /dev/tty >/dev/tty || die "a tty is required so the passphrase can be typed"

partial="${out_dir}/.minikms-db-backup.$$.${RANDOM}.partial"
if [[ -e "$partial" ]]; then
  die "temporary archive path already exists"
fi

dump_cmd=(pg_dump --no-password)
case "$format" in
  custom) dump_cmd+=(--format=custom) ;;
  sql) dump_cmd+=(--format=plain) ;;
esac
dump_cmd+=(--dbname="$db_url")

export PGAPPNAME="${PGAPPNAME:-minikms-db-backup}"

printf '%s\n' "Type the backup passphrase at the gpg prompt. It is not stored." >/dev/tty

set +e
"${dump_cmd[@]}" | gpg \
  --pinentry-mode loopback \
  --no-symkey-cache \
  --cipher-algo AES256 \
  --s2k-mode 3 \
  --s2k-digest-algo SHA512 \
  --s2k-count 65011712 \
  --symmetric \
  --output "$partial"
statuses=("${PIPESTATUS[@]}")
set -e
dump_status=${statuses[0]}
gpg_status=${statuses[1]}

keep_partial() {
  if [[ -e "$partial" ]]; then
    chmod 600 "$partial" 2>/dev/null || true
    printf '%s: incomplete archive kept at %s (not deleted)\n' "$name" "$partial" >&2
  fi
}

if [[ "$dump_status" -ne 0 || "$gpg_status" -ne 0 ]]; then
  keep_partial
  die "database dump or encryption failed"
fi
if [[ ! -s "$partial" ]]; then
  keep_partial
  die "encrypted archive is empty"
fi

chmod 600 "$partial"
# A hard link refuses an existing file or a directory. mv -n would move the
# archive inside a directory created at the destination.
if ! python3 - "$partial" "$output" <<'PY'
import os
import sys

src, dst = sys.argv[1], sys.argv[2]
try:
    os.link(src, dst)
except OSError:
    sys.exit(1)
os.unlink(src)
PY
then
  chmod 600 "$partial" 2>/dev/null || true
  die "refusing to overwrite ${output}; encrypted bytes kept at ${partial}"
fi
if [[ ! -f "$output" ]]; then
  die "refusing to publish ${output}; destination is not a file"
fi
chmod 600 "$output"

# noclobber: do not replace a note that appeared after the earlier check.
quoted_output=$(printf '%q' "$output")
set +e
set -C
{
  printf '%s\n' "miniKMS encrypted database backup"
  printf '%s\n' "archive: ${output}"
  printf '%s\n' "format: ${format}"
  printf '%s\n' "created_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '%s\n' "The passphrase was typed on the tty. It is not in this file."
  printf '%s\n' "Decrypt on the tty: gpg --pinentry-mode loopback --decrypt --output minikms-restore.dump -- ${quoted_output}"
  printf '%s\n' "Restore into an empty database. Do not restore into the live populated database."
  if [[ "$format" == "custom" ]]; then
    printf '%s\n' "Then run pg_restore --exit-on-error --no-password --dbname \"\$EMPTY_DATABASE_URL\" minikms-restore.dump"
  else
    printf '%s\n' "Then run psql --no-password --set ON_ERROR_STOP=1 \"\$EMPTY_DATABASE_URL\" -f minikms-restore.dump"
  fi
  printf '%s\n' "Restore plan:"
  printf '%s\n' "Restore that dump into an empty database."
  printf '%s\n' "Keep the previous miniKMS image until the raw member-key read fallback is removed."
  printf '%s\n' "Do not delete this backup."
} > "$note"
note_status=$?
set +C
set -e
if [[ "$note_status" -eq 0 ]]; then
  chmod 600 "$note"
fi

mode_of() {
  local path="$1"
  local mode=""
  # GNU stat uses -c. BSD stat (macOS) rejects -c and uses -f.
  if mode=$(stat -c '%a' -- "$path" 2>/dev/null); then
    :
  else
    mode=$(stat -f '%Lp' "$path" 2>/dev/null) || true
  fi
  mode=${mode#0}
  printf '%s' "$mode"
}

out_mode=$(mode_of "$output")
[[ "$out_mode" == "600" ]] || die "expected mode 600 on ${output}, got ${out_mode:-unknown}"
if [[ "$note_status" -eq 0 ]]; then
  note_mode=$(mode_of "$note")
  [[ "$note_mode" == "600" ]] || die "expected mode 600 on ${note}, got ${note_mode:-unknown}"
fi

printf '%s\n' "archive: ${output}"
if [[ "$note_status" -eq 0 ]]; then
  printf '%s\n' "note: ${note}"
fi
printf '%s\n' "format: ${format}"
printf '%s\n' "mode: 600"
printf '%s\n' "Restore plan:"
printf '%s\n' "Restore that dump into an empty database."
printf '%s\n' "Keep the previous miniKMS image until the raw member-key read fallback is removed."
printf '%s\n' "Do not delete this backup."
if [[ "$note_status" -ne 0 ]]; then
  die "archive written but the note was not created: ${output}"
fi
