#!/bin/sh
# e2e test runner: starts the image built by build.sh, exercises the OAuth
# callback handshake through the shipped Caddyfile, and compares exact bytes.
set -eu

IMAGE=${IMAGE:-caddy-authenticate:test}
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
FIXTURES="$ROOT/test/e2e/fixtures"
BASE=http://127.0.0.1:18080
IDP=http://127.0.0.1:18081

fail() {
	printf 'e2e: %s\n' "$1" >&2
	if [ -n "${CID:-}" ]; then
		docker logs "$CID" >&2 || true
	fi
	exit 1
}

cleanup() {
	if [ -n "${CID:-}" ]; then
		docker kill "$CID" >/dev/null 2>&1 || true
		docker rm -f "$CID" >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT INT TERM

CID=$(docker run -d \
	-p 127.0.0.1:18080:18080 \
	-p 127.0.0.1:18081:18081 \
	-v "$FIXTURES/Caddyfile:/etc/caddy/Caddyfile:ro" \
	"$IMAGE" run --config /etc/caddy/Caddyfile --adapter caddyfile)

i=0
while [ "$i" -lt 30 ]; do
	if curl -fsS "$BASE/" >/dev/null 2>&1; then
		break
	fi
	i=$((i + 1))
	sleep 1
done
[ "$i" -lt 30 ] || fail "image did not become ready"

[ "$(curl -fsS "$BASE/")" = "root" ] || fail "root response mismatch"

curl -fsS -c /tmp/caddy-auth.jar -D /tmp/caddy-auth-login.hdr -o /tmp/caddy-auth-login.body \
	"$BASE/auth/login?provider=test&return_to=/private" || fail "login request failed"
LOCATION=$(awk 'tolower($1) == "location:" {print $2}' /tmp/caddy-auth-login.hdr | tr -d '\r')
[ -n "$LOCATION" ] || fail "login did not redirect"
STATE=$(printf '%s' "$LOCATION" | sed -n 's/.*[?&]state=\([^&]*\).*/\1/p')
[ -n "$STATE" ] || fail "login redirect has no state"

curl -fsS -b /tmp/caddy-auth.jar -D /tmp/caddy-auth-callback.hdr -o /tmp/caddy-auth-callback.body \
	"$BASE/auth/callback?code=abc&state=$STATE" || fail "callback request failed"
[ "$(cat /tmp/caddy-auth-callback.body)" = \
	"root" ] || fail "callback did not hand off to next"

curl -fsS -D /tmp/caddy-auth-denied.hdr -o /tmp/caddy-auth-denied.body \
	"$BASE/auth/callback?code=abc&state=invalid" || fail "invalid callback request failed"
[ "$(cat /tmp/caddy-auth-denied.body)" = \
	"denied" ] || fail "invalid state body mismatch"

curl -fsS -c /tmp/caddy-auth-denied.jar -D /tmp/caddy-auth-denied-login.hdr -o /tmp/caddy-auth-denied-login.body \
	"$BASE/auth/login?provider=denied&return_to=/private" || fail "denied login request failed"
DENIED_STATE=$(printf '%s' "$(cat /tmp/caddy-auth-denied-login.hdr)" | sed -n 's/.*[?&]state=\([^&]*\).*/\1/p' | tr -d '\r')
[ -n "$DENIED_STATE" ] || fail "denied login has no state"
curl -fsS -b /tmp/caddy-auth-denied.jar -D /tmp/caddy-auth-claim.hdr -o /tmp/caddy-auth-claim.body \
	"$BASE/auth/callback?code=abc&state=$DENIED_STATE" || fail "claim callback failed"
[ "$(cat /tmp/caddy-auth-claim.body)" = \
	"denied" ] || fail "claim denial did not run denied chain"

TOKEN=$(cat "$FIXTURES/gis-id-token")
curl -fsS -b "g_csrf_token=csrf" \
	-d "id_token=$TOKEN&g_csrf_token=wrong" \
	-D /tmp/caddy-auth-gis-csrf.hdr -o /tmp/caddy-auth-gis-csrf.body \
	"$BASE/auth/callback?provider=google&return_to=/private" || fail "gis csrf request failed"
[ "$(cat /tmp/caddy-auth-gis-csrf.body)" = \
	"denied" ] || fail "gis csrf mismatch did not run denied chain"

curl -fsS -b "g_csrf_token=csrf" \
	-d "id_token=$TOKEN&g_csrf_token=csrf" \
	-D /tmp/caddy-auth-gis.hdr -o /tmp/caddy-auth-gis.body \
	"$BASE/auth/callback?provider=google&return_to=/private" || fail "gis callback request failed"
[ "$(cat /tmp/caddy-auth-gis.body)" = \
	"root" ] || fail "gis callback did not hand off to next"

curl -fsS -D /tmp/caddy-auth-logout.hdr -o /tmp/caddy-auth-logout.body \
	"$BASE/auth/logout" || fail "logout request failed"
[ "$(cat /tmp/caddy-auth-logout.body)" = \
	"root" ] || fail "logout did not fall through to next"

VERSION=$(docker run --rm --entrypoint /bin/caddy "$IMAGE" version)
printf '%s' "$VERSION" | grep -q 'v2.11.9' || fail "image Caddy version mismatch: $VERSION"

if grep -Rqi 'set-cookie: caddy_auth=' /tmp/caddy-auth-*.hdr; then
	fail "authenticate wrote a session cookie"
fi

docker run --rm --entrypoint /bin/caddy \
	-v "$FIXTURES/approved-denied.caddyfile:/etc/caddy/Caddyfile:ro" \
	"$IMAGE" validate --config /etc/caddy/Caddyfile --adapter caddyfile \
	>/tmp/caddy-auth-validate.out 2>&1 || fail "approved/denied Caddyfile rejected: $(cat /tmp/caddy-auth-validate.out)"

printf 'e2e: ok\n'