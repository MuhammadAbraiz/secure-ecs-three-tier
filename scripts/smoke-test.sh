#!/usr/bin/env bash
# Starts an image the way the ECS task definition will (read-only root file
# system, all Linux capabilities dropped, no privilege escalation, tmpfs only
# where the process must write) and checks that it serves what it should.
# usage: smoke-test.sh <api|web> <image>
set -euo pipefail

app="$1"
image="$2"
name="smoke-${app}"
hardening=(--read-only --cap-drop ALL --security-opt no-new-privileges)

cleanup() { docker rm -f "$name" > /dev/null 2>&1 || true; }
trap cleanup EXIT

case "$app" in
  api)
    # Dummy settings: start-up must not need the database or Cognito.
    docker run -d --name "$name" "${hardening[@]}" -p 8000:8000 \
      -e AWS_REGION=us-east-1 -e COGNITO_USER_POOL_ID=us-east-1_SMOKE -e COGNITO_CLIENT_ID=smoke \
      -e DB_HOST=db.invalid -e DB_NAME=taskapp -e DB_USER=taskapp_app \
      "$image" > /dev/null
    base=http://localhost:8000
    ;;
  web)
    docker run -d --name "$name" "${hardening[@]}" -p 8080:8080 \
      --tmpfs /tmp:size=16m --tmpfs /etc/nginx/conf.d:size=1m,uid=101,gid=101 \
      -e COGNITO_DOMAIN=auth.example.com -e COGNITO_CLIENT_ID=smoke-client \
      "$image" > /dev/null
    base=http://localhost:8080
    ;;
  *) echo "unknown app: $app" >&2; exit 2 ;;
esac

for _ in $(seq 1 30); do
  curl --silent --fail "$base/healthz" > /dev/null && break
  sleep 1
done

fail() { echo "::error::smoke test ($app): $1"; docker logs "$name" 2>&1 | tail -n 20; exit 1; }
check() { echo "ok: $1"; }

[ "$(docker inspect -f '{{.Config.User}}' "$image")" != "" ] || fail "image runs as root"
[ "$(docker inspect -f '{{.Config.User}}' "$image")" != "0" ] || fail "image runs as root"
check "runs as non-root user $(docker inspect -f '{{.Config.User}}' "$image")"

curl --silent --fail "$base/healthz" > /dev/null || fail "/healthz not answering"
check "/healthz"

if [ "$app" = api ]; then
  code=$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/api/tasks")
  [ "$code" = 401 ] || fail "/api/tasks without a token returned $code, expected 401"
  check "/api/tasks without a token is 401"
  code=$(curl --silent --output /dev/null --write-out '%{http_code}' "$base/docs")
  [ "$code" = 404 ] || fail "/docs returned $code, expected 404"
  check "/docs is not exposed"
else
  # HTTP header lines end in \r\n; strip \r so "$" anchors match.
  headers=$(curl --silent --fail --dump-header - --output /dev/null "$base/" | tr -d '\r')
  for h in "content-security-policy: default-src 'self'" "strict-transport-security" "x-content-type-options: nosniff" "referrer-policy: no-referrer"; do
    grep -qi "^${h}" <<<"$headers" || fail "missing header: $h"
  done
  grep -qi "connect-src 'self' https://auth.example.com" <<<"$headers" || fail "CSP does not allow the Cognito domain"
  grep -qi "^server: nginx$" <<<"$headers" || fail "server header shows a version"
  check "security headers on /"
  config=$(curl --silent --fail "$base/config.json")
  [ "$config" = '{"cognitoDomain":"auth.example.com","clientId":"smoke-client"}' ] || fail "unexpected /config.json: $config"
  check "/config.json rendered from the environment"
  headers=$(curl --silent --fail --dump-header - --output /dev/null "$base/config.json" | tr -d '\r')
  grep -qi "^content-security-policy" <<<"$headers" || fail "security headers missing on /config.json"
  check "security headers on /config.json too"
fi
