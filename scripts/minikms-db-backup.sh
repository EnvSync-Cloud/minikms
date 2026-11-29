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
from urllib.parse import unquote

url = os.environ["MINIKMS_DB_URL"]
pgpass_path = sys.argv[1]

def esc(value):
    return value.replace("\\", "\\\\").replace(":", "\\:")

def write_pgpass(hosts, database, user, password):
    if not password:
        return
    if "\n" in password or "\r" in password:
        raise SystemExit("password cannot be stored in a pgpass record")
    if not database:
        database = user or "*"
    if not user:
        user = "*"
    if not hosts:
        hosts = [("*", "*")]
    lines = []
    for host, port in hosts:
        lines.append(":".join(esc(part) for part in (host or "*", port or "*", database, user, password)))
    with open(pgpass_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    os.chmod(pgpass_path, 0o600)

def split_hosts(hostspec):
    hosts = []
    i = 0
    while i < len(hostspec):
        if hostspec[i] == "[":
            end = hostspec.find("]", i)
            if end < 0:
                hosts.append((hostspec[i:], "*"))
                break
            host = hostspec[i + 1:end]
            i = end + 1
            port = "*"
            if i < len(hostspec) and hostspec[i] == ":":
                stop = hostspec.find(",", i)
                if stop < 0:
                    stop = len(hostspec)
                port = hostspec[i + 1:stop] or "*"
                i = stop
            hosts.append((host, port))
        else:
            stop = hostspec.find(",", i)
            if stop < 0:
                stop = len(hostspec)
            token = hostspec[i:stop]
            if ":" in token:
                host, port = token.rsplit(":", 1)
                port = port or "*"
            else:
                host, port = token, "*"
            hosts.append((host, port))
            i = stop
        if i < len(hostspec) and hostspec[i] == ",":
            i += 1
            if i == len(hostspec):
                hosts.append(("", "*"))
    return [(unquote(host), port) for host, port in hosts]

def parse_conninfo(text):
    parts = []
    i = 0
    n = len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break
        start = i
        while i < n and not text[i].isspace() and text[i] != "=":
            i += 1
        key = text[start:i]
        while i < n and text[i].isspace():
            i += 1
        if i >= n or text[i] != "=":
            continue
        i += 1
        while i < n and text[i].isspace():
            i += 1
        if i < n and text[i] == "'":
            i += 1
            chars = []
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    chars.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        chars.append("'")
                        i += 2
                        continue
                    i += 1
                    break
                chars.append(text[i])
                i += 1
            value = "".join(chars)
        else:
            chars = []
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    chars.append(text[i + 1])
                    i += 2
                    continue
                if text[i].isspace():
                    break
                chars.append(text[i])
                i += 1
            value = "".join(chars)
        parts.append((key, value))
    return parts

def quote_conninfo(value):
    if value == "" or any(ch.isspace() or ch in "'\\=" for ch in value):
        return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"
    return value

def pair_ports(hosts, port_value):
    ports = [part or "*" for part in port_value.split(",")]
    if not hosts:
        return [("*", ports[0] if len(ports) == 1 else "*")]
    if len(ports) == 1:
        return [(host, ports[0]) for host, _port in hosts]
    paired = []
    for index, (host, _port) in enumerate(hosts):
        port = ports[index] if index < len(ports) else "*"
        paired.append((host, port))
    return paired

def query_pairs(query):
    pairs = []
    for part in query.split("&"):
        if not part:
            continue
        if "=" in part:
            key, value = part.split("=", 1)
        else:
            key, value = part, ""
        pairs.append((unquote(key), unquote(value)))
    return pairs

def strip_query(query, drop_passfile):
    banned = {"password"}
    if drop_passfile:
        banned.add("passfile")
    kept = []
    for part in query.split("&"):
        if not part:
            continue
        key = unquote(part.split("=", 1)[0])
        if key in banned:
            continue
        kept.append(part)
    return "&".join(kept)

if url.startswith("postgresql://") or url.startswith("postgres://"):
    scheme, rest = url.split("://", 1)
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    if rest.startswith("/"):
        authority, path = "", rest
    else:
        slash = len(rest)
        depth = 0
        for index, char in enumerate(rest):
            if char == "[":
                depth += 1
            elif char == "]":
                depth = max(0, depth - 1)
            elif char == "/" and depth == 0:
                slash = index
                break
        authority, path = rest[:slash], rest[slash:]
    if "@" in authority:
        userinfo, hostspec = authority.rsplit("@", 1)
    else:
        userinfo, hostspec = "", authority
    if ":" in userinfo:
        raw_user, raw_password = userinfo.split(":", 1)
    else:
        raw_user, raw_password = userinfo, ""
    user = unquote(raw_user)
    password = unquote(raw_password)
    database = unquote(path.lstrip("/").split("?", 1)[0])
    hosts = split_hosts(hostspec) if hostspec else []
    for key, value in query_pairs(query):
        if key in ("dbname", "database"):
            database = value
        elif key == "user":
            user = value
        elif key == "password":
            password = value
        elif key == "host":
            hosts = split_hosts(value)
        elif key == "port":
            hosts = pair_ports(hosts, value)
    if not database:
        database = user
    write_pgpass(hosts, database, user, password)
    rebuilt_authority = f"{raw_user}@{hostspec}" if raw_user else hostspec
    shown_query = strip_query(query, bool(password))
    suffix = f"?{shown_query}" if shown_query else ""
    print(f"{scheme}://{rebuilt_authority}{path}{suffix}")
else:
    parts = parse_conninfo(url)
    fields = {key: value for key, value in parts}
    password = fields.get("password", "")
    user = fields.get("user", "")
    database = fields.get("dbname", fields.get("database", "")) or user
    hosts = split_hosts(fields["host"]) if fields.get("host") else []
    if fields.get("port"):
        hosts = pair_ports(hosts, fields["port"])
    write_pgpass(hosts, database, user, password)
    hidden = {"password"}
    if password:
        hidden.add("passfile")
    print(" ".join(
        f"{key}={quote_conninfo(value)}"
        for key, value in parts
        if key not in hidden
    ))
PY
)
if [[ -s "$pgpass" ]]; then
  export PGPASSFILE="$pgpass"
  unset PGPASSWORD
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
