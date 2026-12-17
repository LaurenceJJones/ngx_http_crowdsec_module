#!/usr/bin/env bash
# Local repro: AppSec POST body inspection must reach proxy_pass upstream (not nginx 404).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${1:-nginx-crowdsec:test}"
STATE="$(mktemp -d "${RUNNER_TEMP:-/tmp}/cs-proxy-post-XXXXXXXX")"
NET="${STATE##*/}"
UA='Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0'
MP=$'------b\r\nContent-Disposition: form-data; name="email"\r\n\r\na@b.c\r\n------b--\r\n'

cleanup() {
  docker rm -f "$NET-nginx" "$NET-mock" "$NET-up" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$STATE"
}
trap cleanup EXIT

cp "$ROOT/tests/mock_lapi.py" "$ROOT/tests/mock_upstream.py" "$STATE/"
echo '{"new":[],"deleted":[]}' >"$STATE/decisions.json"
echo '{"_status":403,"action":"ban","check_body":"block-me"}' >"$STATE/appsec.json"

docker network create "$NET"

docker run -d --name "$NET-mock" --network "$NET" --network-alias crowdsec \
  -v "$STATE:/state:ro,z" python:3.13-alpine python /state/mock_lapi.py

docker run -d --name "$NET-up" --network "$NET" --network-alias upstream \
  -v "$STATE:/state:ro,z" python:3.13-alpine python /state/mock_upstream.py

upstream_ready=0
for _ in $(seq 1 30); do
  if docker run --rm --network "$NET" python:3.13-alpine \
    python -c "import socket; s=socket.create_connection(('upstream',9000),1); s.close()" \
    2>/dev/null; then
    upstream_ready=1
    break
  fi
  sleep 1
done
test "$upstream_ready" = 1

docker run -d --name "$NET-nginx" --network "$NET" --network-alias nginx-test \
  -e CROWDSEC_BOUNCER_KEY=test-bouncer-key-12345 \
  "$IMAGE"

sleep 3
docker exec "$NET-nginx" nginx -t

post() {
  docker run --rm --network "$NET" curlimages/curl:8.16.0 -sS --max-time 10 -o /dev/null -w '%{http_code}' "$@"
}

blocked=$(post -d 'x=block-me' -H "User-Agent: $UA" http://nginx-test:8080/proxy/login)
urlencoded=$(post -X POST -d 'x=y' -H "User-Agent: $UA" http://nginx-test:8080/proxy/login)
multipart=$(post -X POST -H "User-Agent: $UA" \
  -H 'Content-Type: multipart/form-data; boundary=----b' \
  --data-binary "$MP" http://nginx-test:8080/proxy/login)

echo "image: $IMAGE"
echo "blocked POST:    $blocked (expect 403)"
echo "urlencoded POST: $urlencoded (expect 204)"
echo "multipart POST:  $multipart (expect 204)"

test "$blocked" = 403
test "$urlencoded" = 204
test "$multipart" = 204

echo "OK: AppSec POST + proxy_pass"
