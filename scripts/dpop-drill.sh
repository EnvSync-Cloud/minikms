#!/usr/bin/env bash
# Disposable two-replica drill. Tears the local compose stack down, including its data.
set -euo pipefail
cd "$(dirname "$0")/.."
drill_compose="$(mktemp)"
sed -e 's/"50051:50051"/"50151:50051"/' -e 's/"50052:50051"/"50152:50051"/' docker-compose.test.yaml > "$drill_compose"
compose=(docker compose --project-directory "$PWD" -f "$drill_compose" -p minikms-dpop-drill)
export MINIKMS_ADDR_1=localhost:50151
export MINIKMS_ADDR_2=localhost:50152
export MINIKMS_ADDR="$MINIKMS_ADDR_1"
export MINIKMS_RATE_LIMIT_PER_SECOND=5000
export MINIKMS_RATE_LIMIT_BURST=5000
drill_bin=""

cleanup() {
  docker rm -f dpop-drill >/dev/null 2>&1 || true
  "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -f "$drill_compose" "$drill_bin"
}
trap cleanup EXIT

case "$(uname -m)" in
  arm64 | aarch64) goarch=arm64 ;;
  x86_64 | amd64) goarch=amd64 ;;
  *) echo "unsupported architecture $(uname -m)"; exit 1 ;;
esac
drill_bin="$(mktemp)"
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -o "$drill_bin" ./examples/dpop-drill

export MINIKMS_DPOP_ISSUER=https://issuer.drill.local
export MINIKMS_DPOP_AUDIENCE=https://issuer.drill.local
export MINIKMS_DPOP_ALLOWED_HTU_ORIGINS=https://api.drill.local
# The drill process serves this on the compose network, next to Redis.
export MINIKMS_DPOP_JWKS_URL=http://dpop-drill:18099/jwks

log="$(mktemp)"
cleanup_log() { rm -f "$log"; }
trap 'cleanup; cleanup_log' EXIT

run_mode() {
  export MINIKMS_DPOP_MODE="$1"
  echo "==> mode ${MINIKMS_DPOP_MODE}"
  "${compose[@]}" up -d --build --wait --force-recreate minikms-1 minikms-2
  if [ "$1" = "off" ]; then
    echo "==> standalone off e2e"
    go run ./examples/grpc-e2e/
    go run ./examples/grpc-ha-e2e/
  fi
  docker rm -f dpop-drill >/dev/null 2>&1 || true
  docker run --name dpop-drill --network minikms-dpop-drill_default --rm \
    -e DRILL_MODE="$1" \
    -e MINIKMS_ADDR_1=minikms-1:50051 \
    -e MINIKMS_ADDR_2=minikms-2:50051 \
    -v "$drill_bin:/dpop-drill:ro" \
    --entrypoint /dpop-drill \
    alpine:3.20 | tee -a "$log"
  if [ "$1" = "monitor" ]; then
    count="$("${compose[@]}" logs --no-color minikms-1 minikms-2 | grep -c "dpop check" || true)"
    echo "monitor_recorded=${count} label=measured"
    if [ "${count}" -lt 1 ]; then
      echo "monitor did not record a proof check"
      exit 1
    fi
  fi
}

run_mode off
run_mode monitor
run_mode enforce

python3 - "$log" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
found = {}
for match in re.finditer(r"decrypt_p99_ms=([0-9.]+).*mode=(\w+)", text):
    found[match.group(2)] = float(match.group(1))
if "off" not in found or "enforce" not in found:
    sys.exit("missing decrypt p99 samples")
added = found["enforce"] - found["off"]
print(f"added_decrypt_p99_ms={added:.3f} off_p99_ms={found['off']:.3f} enforce_p99_ms={found['enforce']:.3f} label=measured host=local-disposable-compose")
if added >= 1:
    sys.exit("added decrypt p99 is not under 1 ms")
PY
echo "drill host=local-disposable-compose label=measured"
