#!/usr/bin/env bash
# Compare the Rust module with the OpenResty Lua bouncer on the same static file.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BENCH="$ROOT/benchmarks"
COMPOSE=(docker compose -f "$BENCH/docker-compose.yml" -p "csbench$$")
WRK_THREADS="${WRK_THREADS:-2}"
WRK_CONNECTIONS="${WRK_CONNECTIONS:-64}"
WRK_DURATION="${WRK_DURATION:-10s}"
BENCH_STATE="$(mktemp -d)"
export BENCH_STATE

cleanup() {
  if (( $? )); then
    "${COMPOSE[@]}" logs --tail 15 >&2 || true
  fi
  "${COMPOSE[@]}" down
  rm -rf "$BENCH_STATE"
}
trap cleanup EXIT

if [[ -z "${NGINX_CROWDSEC_IMAGE:-}" ]]; then
  docker build -f "$ROOT/docker/Dockerfile" -t nginx-crowdsec:bench "$ROOT"
fi

mkdir "$BENCH_STATE/state"
cp "$ROOT/tests/mock_lapi.py" "$BENCH/rust/nginx.conf" "$BENCH/appsec.conf" \
  "$BENCH/openresty/default.conf" "$BENCH_STATE"
echo 'worker_processes 2;' >"$BENCH_STATE/workers.main"
echo ok >"$BENCH_STATE/ok.txt"
echo '{"new":[],"deleted":[]}' >"$BENCH_STATE/state/decisions.json"
"${COMPOSE[@]}" up -d mock appsec wrk
"${COMPOSE[@]}" exec -T wrk apk add --no-cache wrk curl
client_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$("${COMPOSE[@]}" ps -q wrk)")"
[[ -n "$client_ip" ]]

write_state() {
  python3 "$BENCH/generate_decisions.py" "$client_ip" "$@" >"$BENCH_STATE/state/next"
  mv "$BENCH_STATE/state/next" "$BENCH_STATE/state/decisions.json"
}

check_both() {
  local expected="$1" path="$2" url status
  for url in http://nginx-rust:8080 http://openresty; do
    for _ in {1..30}; do
      status="$("${COMPOSE[@]}" exec -T wrk curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$url/$path" || true)"
      [[ "$status" == "$expected" ]] && break
      sleep 1
    done
    if [[ "$status" != "$expected" ]]; then
      echo "Expected HTTP $expected at $url/$path, got $status" >&2
      exit 1
    fi
  done
}

appsec_count() {
  "${COMPOSE[@]}" exec -T wrk curl -fsS http://appsec:7422/status | awk 'NR==3 {print $3}'
}

run_wrk() {
  local scenario="$1" service="$2" url="$3" container before start_pid sample calls
  echo "Running $scenario ($service)" >&2
  container="$("${COMPOSE[@]}" ps -q "$service")"
  before="$(appsec_count)"
  "${COMPOSE[@]}" exec -T wrk wrk -t"$WRK_THREADS" -c"$WRK_CONNECTIONS" -d"$WRK_DURATION" --latency "$url/ok.txt" >"$BENCH_STATE/wrk.log" &
  start_pid=$!
  sleep 1
  sample="$(docker stats "$container" --no-stream --format '{{.MemUsage}}, {{.CPUPerc}}')"
  if ! kill -0 "$start_pid" 2>/dev/null; then
    echo "wrk finished before the resource sample. Increase WRK_DURATION." >&2
    exit 1
  fi
  wait "$start_pid"
  # The second stub_status request counts itself.
  calls=$(( $(appsec_count) - before - 1 ))
  python3 - "$scenario" "$service" "$sample" "$calls" "$BENCH_STATE/wrk.log" >>"$BENCH_STATE/rows" <<'PY'
import json, pathlib, re, sys

scenario, service, sample, calls, path = sys.argv[1:]
out = pathlib.Path(path).read_text()
print(out, file=sys.stderr)
if "Socket errors" in out or "Non-2xx" in out:
    sys.exit("wrk reported errors")
requests = int(re.search(r"(\d+) requests in", out)[1])
if requests == 0 or (int(calls) < requests if scenario == "appsec-get-allow" else int(calls) != 0):
    sys.exit(f"Unexpected AppSec count: {calls} for {requests} requests")

def latency_ms(label):
    match = re.search(label + r"\s+([\d.]+)(ms|us|s)", out)
    return float(match[1]) * {"s": 1000, "ms": 1, "us": 0.001}[match[2]]

print(json.dumps(dict(
    scenario=scenario, bouncer=service, requests=requests, appsec_calls=int(calls),
    rps=float(re.search(r"Requests/sec:\s+([\d.]+)", out)[1]),
    latency_avg_ms=latency_ms("Latency"), p99_ms=latency_ms("99%"), mem_cpu_loaded=sample,
)))
PY
}

run_scenario() {
  local name="$1" decisions="$2"
  export APPSEC_URL=""
  if [[ "$name" == appsec-get-allow ]]; then
    export APPSEC_URL=http://appsec:7422/
    cp "$BENCH/rust/nginx-appsec.conf" "$BENCH_STATE/nginx-appsec.conf"
  else
    : >"$BENCH_STATE/nginx-appsec.conf"
  fi
  write_state
  "${COMPOSE[@]}" up -d --force-recreate nginx-rust openresty
  check_both 403 ok.txt
  write_state "$decisions"
  check_both 200 ok.txt
  echo '{"new":[],"deleted":[]}' >"$BENCH_STATE/state/next"
  mv "$BENCH_STATE/state/next" "$BENCH_STATE/state/decisions.json"
  if [[ -n "$APPSEC_URL" ]]; then
    check_both 403 probe
  fi
  run_wrk "$name" nginx-rust http://nginx-rust:8080
  run_wrk "$name" openresty http://openresty
}

run_scenario stream-empty 0
run_scenario stream-5k-miss 5000
run_scenario appsec-get-allow 0

host="$(uname -sr) $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"
lua_image="$(docker image inspect crowdsecurity/openresty:latest --format '{{index .RepoDigests 0}}')"
python3 - "$BENCH" "$host" "$lua_image" "$WRK_THREADS" "$WRK_CONNECTIONS" "$WRK_DURATION" "$BENCH_STATE/rows" <<'PY'
import datetime, json, pathlib, sys

bench, host, lua_image, threads, conns, duration, rows = sys.argv[1:]
bench = pathlib.Path(bench)
date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
data = dict(date_utc=date, host=host, openresty=lua_image, wrk_threads=int(threads),
            wrk_connections=int(conns), wrk_duration=duration, rows=[json.loads(line) for line in open(rows)])
(bench / "results.json").write_text(json.dumps(data, indent=2) + "\n")
lines = [
    "# Benchmark of the Rust module and OpenResty Lua bouncer",
    "",
    f"Run on {date} with {host}",
    "",
    f"Both servers use two workers and serve the same static file. The load generator runs `wrk -t{threads} -c{conns} -d{duration} --latency`.",
    f"The Lua image was `{lua_image}`.",
    "",
    "Before each scenario both servers must block and then allow the load generator via the mock decision stream. "
    "The stream runs use zero and 5,000 unrelated bans. The AppSec run uses a local NGINX mock that must block a probe, then allow the measured requests.",
    "",
    "Memory and CPU are a single Docker sample taken during load. AppSec counts include in-flight requests at shutdown. "
    "These figures describe the entire local setup, including the HTTP mock in the AppSec run.",
    "",
    "| Scenario | Server | Requests/s | Mean ms | p99 ms | Requests | AppSec calls | Memory, CPU |",
    "|---|---|---:|---:|---:|---:|---:|---|",
]
for row in data["rows"]:
    lines.append("| {scenario} | {bouncer} | {rps:.0f} | {latency_avg_ms:.3f} | {p99_ms:.3f} | {requests} | {appsec_calls} | {mem_cpu_loaded} |".format(**row))
lines += ["", "Run `./benchmarks/run.sh` to reproduce. Override `WRK_THREADS`, `WRK_CONNECTIONS` or `WRK_DURATION` to change the load.", ""]
(bench / "results.md").write_text("\n".join(lines))
PY
cat "$BENCH/results.md"
