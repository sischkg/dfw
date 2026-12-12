#!/usr/bin/env bash
#
# Bring up the DFW authoritative server and four full resolvers (BIND 9,
# Unbound, PowerDNS Recursor, Knot Resolver) with docker compose, then confirm
# that a query through each resolver is answered by the DFW server.
#
# Checks, per resolver:
#   - www.example.com A  -> 192.0.2.10   (positive)
#   - nope.example.com A -> NXDOMAIN     (negative)
#
# Exit status is 0 only when every resolver passes both checks.
#
# Requirements: docker and the docker compose plugin. Run from anywhere:
#   test/fullresolver/run-tests.sh
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v docker >/dev/null 2>&1; then
    echo "docker not found; this interop test needs Docker + docker compose." >&2
    exit 2
fi

compose() { docker compose "$@"; }

cleanup() { compose down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "==> building and starting the stack"
compose up -d --build

# Resolver name -> address on the test network.
names=(bind9 unbound pdns knot-resolver)
declare -A addr=(
    [bind9]=192.168.128.201
    [unbound]=192.168.128.202
    [pdns]=192.168.128.203
    [knot-resolver]=192.168.128.204
)

# dig run inside the client container against a given resolver.
dig_at() { # <resolver-ip> <name> <type> [extra dig args...]
    local ip=$1 name=$2 typ=$3
    shift 3
    compose exec -T client dig +tries=1 +time=2 "$@" @"$ip" "$name" "$typ" 2>/dev/null || true
}

fail=0
echo "==> querying each resolver"
for name in "${names[@]}"; do
    ip=${addr[$name]}

    # Positive: retry while the resolver and auth server finish starting.
    ok=0
    got=""
    for _ in $(seq 1 30); do
        got=$(dig_at "$ip" www.example.com A +short)
        if printf '%s\n' "$got" | grep -q '^192\.0\.2\.10$'; then
            ok=1
            break
        fi
        sleep 1
    done
    if [ "$ok" = 1 ]; then
        echo "PASS  $name  www.example.com A = 192.0.2.10"
    else
        echo "FAIL  $name  www.example.com A (got: ${got:-<none>})"
        fail=1
        continue
    fi

    # Negative: a name that does not exist must come back NXDOMAIN.
    status=$(dig_at "$ip" nope.example.com A | awk -F'status: ' '/status:/{print $2}' | awk -F',' '{print $1}')
    if [ "$status" = "NXDOMAIN" ]; then
        echo "PASS  $name  nope.example.com A = NXDOMAIN"
    else
        echo "FAIL  $name  nope.example.com A (status: ${status:-<none>})"
        fail=1
    fi
done

echo
if [ "$fail" = 0 ]; then
    echo "ALL RESOLVERS OK"
else
    echo "SOME RESOLVERS FAILED" >&2
fi
exit $fail
