# Testing

Two layers: **CI** (fast, every push) and **hub AppSec** (full rule catalog, local only).

## CI — shortest path

```bash
git submodule update --init --recursive   # bats-core, bats-support, bats-assert
docker build --add-host api.hcaptcha.com:127.0.0.1 --build-arg REGRESSION_ARGS=--captcha-stall \
  -f docker/Dockerfile -t nginx-crowdsec:test .
./scripts/test-appsec-proxy-post.sh nginx-crowdsec:test
./scripts/test-bats-ci.sh
```

As in [CI](../.github/workflows/ci.yml), the POST test uses the default configuration without captcha credentials. It checks that AppSec blocks a matching request body and allows form and multipart submissions through to the upstream. The real CrowdSec suite then runs **25 BATS tests** (~5–8 min).

| Tier | Script | Stack | Tests |
|------|--------|-------|-------|
| Integration | `scripts/test-bats-integration.sh` | CrowdSec v1.8.3 + AppSec | 23 |
| Challenge | `scripts/test-bats-challenge.sh` | Bot-challenge collection | 2 |

Run one tier: `./scripts/test-bats-integration.sh` or `./scripts/test-bats-challenge.sh`.

### What CI covers

| Area | Integration | Challenge |
|------|:-----------:|:---------:|
| Stream ban / unban / CIDR / reload | ✓ | — |
| Fallback remediation | ✓ | — |
| AppSec ban / allow / POST body / absolute URLs | ✓ | — |
| Stream + AppSec captcha | ✓ | — |
| Ban templates (JSON / HTML) | ✓ | — |
| Static asset bans (empty 403) | ✓ | — |
| Trusted proxy / X-Forwarded-For | ✓ | — |
| Prometheus metrics | ✓ | — |
| `crowdsec off` bypass | ✓ | — |
| Fail-open (LAPI stopped) | ✓ | — |
| Bot challenge page (CS 1.8) | — | ✓ |

Tests live under `tests/bats/{integration,challenge}/`. Shared helpers: `tests/lib/`.

### Rust and request-lifecycle checks

Run the pure Rust tests locally without nginx headers or linking:

```bash
cargo test -p crowdsec-unit-tests --locked
```

This workspace member imports the production source files directly and shares the root lockfile. It executes JWT, template, provider, protocol, captcha-redirect, and independent decision-expiry tests.

The Docker builder runs the entire module test suite with `./scripts/test-module.sh`. The script links the Rust test binary to the object files from the same NGINX build as the runtime image. It renames NGINX's entry point so Rust can run the test harness. Tests that need a running worker use the real server checks below.

To rerun the full Rust suite or filter by test name, use the builder image.

```bash
docker build --target rust-builder -f docker/Dockerfile -t nginx-crowdsec:builder .
docker run --rm nginx-crowdsec:builder ./scripts/test-module.sh
```

The builder also runs `python3 tests/regression.py` against a real, single-worker nginx and local mock services. It checks valid captcha-session writes, AppSec captcha bans, slow verification, client disconnects, IP/CIDR expiry and overlapping decisions, startup recovery, metrics access controls and uploads, challenge containment, request targets, and template reloads. These regressions use no host bind mounts.

CI runs the slow captcha check in the same builder pass by mapping the provider to a local test listener. The dependency audit and Ubuntu 24.04 module build run in parallel with the image tests.

On release tags, Debian 13 builds in parallel too. The publishing job waits for all checks, then loads the tested image and packages the modules from the same workflow run. Intermediate artifacts expire after one day.

### Other checks (CI)

- `cargo audit` on dependencies

---

## Hub AppSec — full rule catalog (local)

Runs CrowdSec’s official [hub `.appsec-tests`](https://github.com/crowdsecurity/hub/tree/master/.appsec-tests) against this module instead of the OpenResty bouncer. **Not in CI** (~211 nuclei probes, ~7 min).

### Quick run

```bash
docker build -f docker/Dockerfile -t nginx-crowdsec:test .
./scripts/hubtest-setup.sh          # clone hub → .hub/
./scripts/hubtest-target.sh up      # NGINX on :7822 (host network)
./scripts/hubtest-run.sh --all      # full suite
```

Single test: `./scripts/hubtest-run.sh CVE-2017-9841`  
Smoke + hub rule coverage: `./scripts/hubtest-smoke.sh`

Uses Docker runner `crowdsec-hubtest-runner:v1.8.3` (built on first run) when host `cscli`/`nuclei` are missing.

### Module pass rate (last run)

| Metric | Value |
|--------|------:|
| Hub tests run | 211 |
| **AppSec block coverage** | **100% (211/211)** |
| Negative-path assertions | 1 nuance (see below) |

All exploit probes that should be **blocked by AppSec return 403** as expected.

The only nuclei mismatch is `generic-wordpress-uploads-listing`: a **negative test** — it checks that benign `OPTIONS` requests get **405**, not that AppSec blocks an attack. Our target returns **404** instead of **405**; AppSec correctly does not block those requests. We count this as **100% AppSec coverage**; the OPTIONS status code is ordinary nginx method handling, not WAF enforcement.

### Hub rule coverage (catalog)

How many hub AppSec **rules have a test defined** (CrowdSec’s metric, not module pass rate):

```bash
./scripts/hubtest-coverage.sh --percent   # appsec_rules=95%
```

As of last check: **210 / 222** rules have hubtests; gaps are mostly CRS exclusion plugins.

### How it works

1. `cscli hubtest run --appsec` starts ephemeral CrowdSec (AppSec `:4241`, LAPI `:8181`).
2. Nuclei sends exploit traffic to `http://127.0.0.1:7822/` (our module).
3. Test passes when the response matches the template (usually **403** on blocked paths).

Target config: `docker/nginx.hubtest.conf`, `docker/compose.hubtest.yml`.

### Troubleshooting

| Issue | Fix |
|-------|-----|
| Target down | `./scripts/hubtest-target.sh up` |
| `patterns: file exists` | `docker run --rm -v $PWD/.hub:/hub:z alpine sh -c 'rm -rf /hub/.appsec-tests/*/runtime'` |
| SELinux volume errors | compose mounts use `:z` (Fedora) |
| Failure details | Nuclei dumps in `.hub/.appsec-tests/<test>/runtime/*_stderr.txt` |

---

## Coverage summary

| Layer | Scope | Where | Status |
|-------|--------|-------|--------|
| CI BATS | Feature smoke + real CrowdSec paths | GitHub Actions | 25 tests |
| Hub catalog | Rules with nuclei tests defined | Local | 95% (210/222 rules) |
| Hub execution | AppSec blocks all positive probes | Local | **100% (211/211)** |
