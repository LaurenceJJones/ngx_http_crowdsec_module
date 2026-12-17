# Benchmark of the Rust module and OpenResty Lua bouncer

Run on 2026-12-17 12:52 UTC with Linux 7.0.9-105.fc43.x86_64 12th Gen Intel(R) Core(TM) i7-12700H

Both servers use two workers and serve the same static file. The load generator runs `wrk -t2 -c64 -d10s --latency`.
The Lua image was `crowdsecurity/openresty@sha256:7df24ec584e69b9656e38a8b7005ccdf75cf060c256bb9689adbec360679f67b`.

Before each scenario both servers must block and then allow the load generator via the mock decision stream. The stream runs use zero and 5,000 unrelated bans. The AppSec run uses a local NGINX mock that must block a probe, then allow the measured requests.

Memory and CPU are a single Docker sample taken during load. AppSec counts include in-flight requests at shutdown. These figures describe the entire local setup, including the HTTP mock in the AppSec run.

| Scenario | Server | Requests/s | Mean ms | p99 ms | Requests | AppSec calls | Memory, CPU |
|---|---|---:|---:|---:|---:|---:|---|
| stream-empty | nginx-rust | 257807 | 0.246 | 0.335 | 2580347 | 0 | 12.78MiB / 31.07GiB, 142.65% |
| stream-empty | openresty | 62570 | 1.020 | 1.350 | 626822 | 0 | 23.88MiB / 31.07GiB, 184.44% |
| stream-5k-miss | nginx-rust | 251666 | 0.252 | 0.503 | 2520241 | 0 | 13.28MiB / 31.07GiB, 142.74% |
| stream-5k-miss | openresty | 59331 | 1.080 | 1.470 | 594330 | 0 | 16.64MiB / 31.07GiB, 184.91% |
| appsec-get-allow | nginx-rust | 126054 | 0.503 | 1.160 | 1261308 | 1261372 | 18.54MiB / 31.07GiB, 490.13% |
| appsec-get-allow | openresty | 33159 | 1.930 | 3.280 | 332089 | 332151 | 12.34MiB / 31.07GiB, 183.33% |

Run `./benchmarks/run.sh` to reproduce. Override `WRK_THREADS`, `WRK_CONNECTIONS` or `WRK_DURATION` to change the load.
