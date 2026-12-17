# Configuration reference

## Loading the module

```nginx
load_module /etc/nginx/modules/libngx_http_crowdsec_module.so;
```

NGINX dynamic modules are **ABI-specific**. The `.so` must match your NGINX version, platform, and build flags. See release compatibility files on [GitHub Releases](https://github.com/LaurenceJJones/ngx_http_crowdsec_module/releases).

## Directives

All directives can be set at `http`, `server`, or `location` unless noted.

| Directive | Context | Default | Description |
|-----------|---------|---------|-------------|
| `crowdsec` | http, server, location | `off` | Enable/disable CrowdSec checking |
| `crowdsec_url` | http | - | CrowdSec LAPI URL (required) |
| `crowdsec_api_key` | http | - | Bouncer API key (required) |
| `crowdsec_trusted_proxies` | http | - | Optional. CIDRs of reverse proxies; client IP from forwarded header (see [Client IP](#client-ip-behind-a-reverse-proxy)) |
| `crowdsec_real_ip_header` | http | `X-Forwarded-For` | Header read when `crowdsec_trusted_proxies` is set |
| `crowdsec_bypass` | http | - | CIDRs that skip enforcement (resolved client IP) |
| `crowdsec_shm_size` | http | `1m` | Shared memory for decision cache |
| `crowdsec_max_retries` | http | `3` | Startup connection retries |
| `crowdsec_retry_interval` | http | `5` | Seconds between retries |
| `crowdsec_poll_interval` | http | `10` | Seconds between successful LAPI stream polls |
| `crowdsec_lapi_timeout` | http | `30` | LAPI HTTP timeout (seconds) |
| `crowdsec_ban_template` | http, server, location | - | Optional HTML/JSON ban page when `ban_action` is `block` |
| `crowdsec_ban_action` | http, server, location | `block` | `block` or `redirect` |
| `crowdsec_ban_status` | http, server, location | `403` | Block-mode HTTP status (400–599; Lua `RET_CODE`) |
| `crowdsec_ban_redirect_url` | http, server, location | - | Redirect target when `ban_action` is `redirect` |
| `crowdsec_ban_redirect_code` | http, server, location | `302` | Redirect status: `301`–`308` |
| `crowdsec_fallback_remediation` | http | `allow` | Unknown LAPI types: `allow` (ignore), `ban`, or `captcha` |
| `crowdsec_unenforceable_action` | http, server, location | `allow` | When ban/captcha cannot be applied: `allow` or `block` (`crowdsec_ban_status`) |
| `crowdsec_captcha_provider` | http, server, location | - | **Required for captcha.** `hcaptcha`, `recaptcha`, or `turnstile` |
| `crowdsec_captcha_site_key` | http, server, location | - | Provider site key (1–256 bytes) |
| `crowdsec_captcha_secret_key` | http, server, location | - | Provider secret key (1–256 bytes) |
| `crowdsec_captcha_signing_key` | http, server, location | - | 64-char hex key (`openssl rand -hex 32`) |
| `crowdsec_captcha_cookie_name` | http, server, location | `crowdsec_captcha` | Session cookie name (1–64 `A–Z a–z 0–9 _ -`) |
| `crowdsec_captcha_expiry` | http, server, location | `3600` | Session lifetime (seconds) |
| `crowdsec_captcha_fail_open` | http, server, location | `on` | Allow on provider verification failure (POST) |
| `crowdsec_captcha_bind_ip` | http, server, location | `on` | Bind sessions to client IP |
| `crowdsec_captcha_cookie_secure` | http, server, location | `auto` | `auto`, `on`, or `off`. `auto` sets `Secure` on TLS connections, and on `X-Forwarded-Proto: https` only when the TCP peer is in `crowdsec_trusted_proxies` |
| `crowdsec_captcha_template` | http, server, location | - | Required when captcha keys are set and `unenforceable_action` is `block` |
| `crowdsec_appsec_url` | http | - | AppSec agent base URL |
| `crowdsec_appsec` | http, server, location | `off` | Enable AppSec inspection |
| `crowdsec_appsec_always` | http, server, location | `off` | Also inspect before a ban or an unsolved captcha. A solved captcha always reaches AppSec |
| `crowdsec_static_extensions` | http, server, location | `.ico` | File extensions that skip HTML ban/captcha pages (e.g. `.css`, `.js`); use `off` to disable |
| `crowdsec_appsec_api_key` | http | - | Defaults to `crowdsec_api_key` |
| `crowdsec_appsec_timeout` | http | `1000` | AppSec timeout (ms). Runs on nginx's `default` thread pool; does not block the request event loop. |
| `crowdsec_appsec_max_body_size` | http | `10m` | Max body forwarded to AppSec |
| `crowdsec_appsec_failure_action` | http, server, location | `passthrough` | When AppSec is unreachable or returns a non-403 error: `passthrough` or `deny` (`deny` uses the ban template / `crowdsec_ban_action`) |
| `crowdsec_appsec_drop_unreadable_body` | http | `off` | When `on`, temp-file / unreadable / oversized bodies are denied with the ban template. When `off`, AppSec still inspects headers (no body) |
| `crowdsec_bot_challenge` | http, server, location | `off` | CrowdSec 1.8 bot challenge (experimental) |
| `crowdsec_usage_metrics_interval` | http | `900` | Push bouncer metrics to LAPI (`POST /v1/usage-metrics`); `off` disables. Pending counters are flushed on worker shutdown (reload/stop). |
| `crowdsec_metrics` | location | `off` | Expose Prometheus metrics at this location after NGINX access checks. Pair with `crowdsec off` and restrict access with `allow` and `deny` or authentication. |

## Full example

```nginx
load_module /etc/nginx/modules/libngx_http_crowdsec_module.so;

events {
    worker_connections 1024;
}

http {
    crowdsec_url http://127.0.0.1:8080;
    crowdsec_api_key your-bouncer-api-key;
    crowdsec_shm_size 16m;

    # Optional ban page (omit for bare crowdsec_ban_status response)
    # crowdsec_ban_template /etc/nginx/templates/default.html;
    # crowdsec_ban_status 403;

    # Optional captcha (generate signing key: openssl rand -hex 32)
    # crowdsec_captcha_provider turnstile;
    # crowdsec_captcha_site_key ...;
    # crowdsec_captcha_secret_key ...;
    # crowdsec_captcha_signing_key ...;

    # Optional: behind CDN / reverse proxy — only if you do NOT already use
    # nginx real_ip (see "Client IP" section below).
    # crowdsec_trusted_proxies 10.0.0.0/8;
    # crowdsec_real_ip_header CF-Connecting-IP;

    # Optional AppSec
    # crowdsec_appsec_url http://127.0.0.1:7422/;
    # crowdsec_appsec on;
    # crowdsec_appsec_always on;
    # crowdsec_static_extensions .ico .css .js .woff2;

    server {
        listen 80;
        crowdsec on;

        location / {
            proxy_pass http://backend;
        }

        location /health {
            crowdsec off;
            return 200 "OK";
        }
    }
}
```

## Remediation fallback

Two layers cover cases where the bouncer should not blindly follow CrowdSec:

| Situation | Directive | Default |
|-----------|-----------|---------|
| **Unknown LAPI type** (e.g. future `mfa`) | `crowdsec_fallback_remediation` | `allow` (ignore — do not store) |
| **Known type but cannot enforce** (no template, missing captcha keys, send failure) | `crowdsec_unenforceable_action` | `allow` (pass request through) |

```nginx
http {
    crowdsec_fallback_remediation allow;   # or ban / captcha (Lua FALLBACK_REMEDIATION)
    crowdsec_unenforceable_action allow;   # or block (returns crowdsec_ban_status)
    crowdsec_ban_status 403;
}
```

`crowdsec_captcha_fail_open` remains separate: it applies only when the captcha **provider API** fails during POST verification.

## AppSec and bot challenge

AppSec and bot challenge are **off by default**. Enable explicitly:

```nginx
crowdsec_appsec_url http://127.0.0.1:7422/;
crowdsec_appsec on;
crowdsec_appsec_timeout 1000;
crowdsec_appsec_max_body_size 10m;
crowdsec_appsec_failure_action passthrough;
crowdsec_bot_challenge on;  # experimental — CrowdSec 1.8
```

Request bodies (POST/PUT/PATCH/DELETE, and any method with a body) are inspected in the **PRECONTENT** phase so `proxy_pass` keeps the correct content handler. AppSec and captcha-provider HTTP calls run on nginx's native `default` thread pool; they do not block its request event loop. The module requires nginx built with `--with-threads` (check `nginx -V`). Captcha-provider calls have a five-second timeout; AppSec uses `crowdsec_appsec_timeout`.

The AppSec HTTP request uses the **AppSec agent** as `Host`. The incoming vhost is sent as `X-Crowdsec-Appsec-Host`. Client hop-by-hop headers, `Host`, `Content-Length`, and `User-Agent` are not forwarded; remaining client headers are copied first, then CrowdSec `X-Crowdsec-Appsec-*` headers are applied last so they overwrite any client copies.

Bodies that nginx spilled to a temp file, or that exceed `crowdsec_appsec_max_body_size`, are not read on the event loop. By default AppSec still inspects headers; `crowdsec_appsec_drop_unreadable_body on` denies those requests with the ban template.

The pool can be sized with nginx's main-context directive, for example `thread_pool default threads=4 max_queue=128;` outside `http {}`. A full queue uses the configured AppSec/captcha failure policy (captcha queue-unavailable shows the challenge error page rather than fail-open). Queue wait is additional to the HTTP timeout, so bound the queue for your workload.

AppSec `captcha` responses are treated as bans: solving a stream captcha never bypasses a WAF rule. Captcha verification is supported only for LAPI stream decisions. A valid captcha cookie clears only that stream remediation. The next request is still inspected by AppSec, so a WAF ban or bot challenge still applies before the application. When AppSec allows the request, application methods and bodies pass through unchanged; only the verification submission receives a 303 redirect. An unsolved captcha (and any ban) is applied without AppSec unless `crowdsec_appsec_always` is on.

In locations with `crowdsec on`, the module reserves `/crowdsec-internal/challenge/*`, even for bypassed IPs. Unexpected allow responses return 403. Keep these paths in protected locations. IPv4-mapped IPv6 clients (`::ffff:a.b.c.d`) are treated as IPv4 for bans, bypass, and trusted proxies.

## Client IP behind a reverse proxy

The module resolves the client IP from the request **connection address** (the same underlying value `$remote_addr` uses after nginx has processed the request). Ban lookups, bypass rules, captcha IP binding, and AppSec all use this address.

### If you already use nginx `real_ip`

If `set_real_ip_from`, `real_ip_header`, and (when needed) `real_ip_recursive` are configured correctly, **you do not need** `crowdsec_trusted_proxies` or `crowdsec_real_ip_header`. The realip module runs in `POST_READ` (before CrowdSec's access handler) and rewrites the connection address to the end client; CrowdSec then sees that address automatically.

Example (Cloudflare) — no CrowdSec IP directives required:

```nginx
set_real_ip_from 173.245.48.0/20;
# ... other Cloudflare ranges ...
real_ip_header CF-Connecting-IP;
```

Verify with `curl` through the proxy: `$remote_addr` in access logs should match the client you expect to ban.

### If you do not use nginx `real_ip`

Use the module's built-in resolver instead. It mirrors `real_ip_recursive on`: when the TCP peer matches `crowdsec_trusted_proxies`, the client IP is taken from `crowdsec_real_ip_header` (default `X-Forwarded-For`) with right-to-left trusted stripping.

```nginx
crowdsec_trusted_proxies 10.0.0.0/8 172.16.0.0/12;
crowdsec_real_ip_header X-Forwarded-For;
```

For Cloudflare without the realip module:

```nginx
crowdsec_trusted_proxies 173.245.48.0/20;  # repeat for all CF ranges you trust
crowdsec_real_ip_header CF-Connecting-IP;
```

### Pick one approach

Do not configure both nginx `real_ip` and `crowdsec_trusted_proxies` for the same hop — it is redundant. Prefer whichever you already maintain site-wide; the module only needs the connection address to reflect the real client by the time its handlers run.

## Ban templates

Template variables: `{{client_ip}}`, `{{request_method}}`, `{{request_uri}}`, `{{scenario}}`, `{{origin}}`, `{{host}}`.

LAPI IP bans and AppSec `ban` share this page (and `crowdsec_ban_action redirect`). AppSec sets `{{origin}}` to `appsec` and leaves `{{scenario}}` empty.

Built-in examples live in [`templates/`](../templates/). See [`templates/README.md`](../templates/README.md).

## CrowdSec setup

```bash
cscli bouncers add nginx-bouncer   # copy API key into nginx.conf
cscli decisions add --ip 1.2.3.4 --type ban --duration 1h --reason "test"
```

## Architecture

```
NGINX master
  └── shared memory (decision cache, metrics)
        ▲
  workers ──► one elected poller streams LAPI /v1/decisions/stream
        └── access handlers check each request
```

The elected poller requests a full snapshot at startup and after a failed stream poll. After the initial retry budget, attempts continue at `crowdsec_poll_interval`. During reload and recovery, workers use the previous snapshot until the poller publishes the replacement under a single write lock. A cold start has no cached decisions. Existing deadlines continue to expire during a LAPI outage.

The poller tracks decisions by numeric ID or UUID for each address. Without either identifier, records with the same address and type share the longest deadline. A missing duration has no deadline. An explicit zero expires immediately and invalid durations are logged and skipped.

Allow extra memory for the elected poller's private working table. On 64-bit builds, budget about 80 bytes per configured hash slot plus per-decision records, allocation overhead and the decoded LAPI response. The startup notice reports the slot count. Other workers share the published table. Monitor `crowdsec_decision_cache_evictions_total` and raise `crowdsec_shm_size` if decisions are being evicted.

Restart NGINX when replacing the module binary. A configuration reload is enough to refresh templates.

## Troubleshooting

**Module not loading** — check `error_log`; confirm `nginx -V` matches the release you built against.

**LAPI connectivity** — `curl -H "X-Api-Key: KEY" http://127.0.0.1:8080/v1/decisions/stream?startup=true` and `cscli bouncers list`.

**Debug** — per-request CrowdSec messages use `ngx_log_debug_http!`; enable with `error_log ... debug;` in `nginx.conf` (noisy).

### Logging and debugging LAPI polling

The module logs through **nginx's error log**, not stderr. Messages from the background stream poller use the **cycle log** (`cycle_log()`), so they appear in the same `error_log` file as other nginx errors.

Set the global log level to **`notice`** or lower (e.g. `info`, `debug`) to see routine poller messages. At **`warn`** or **`error` only**, successful poll and startup notices are hidden; failures still appear at `warn`.

| Event | Level | When it is logged |
|-------|-------|-------------------|
| Poller thread started | `notice` | Once after worker election, includes LAPI URL |
| Initial sync complete | `notice` | Once after first successful `startup=true` poll |
| Initial sync retry | `warn` | Each failed startup attempt before success |
| Stream update | `info` | Only when a poll returns **new or deleted** decisions (`new > 0` or `deleted > 0`) |
| Stream poll failed | `warn` | HTTP/JSON errors (fail-open; nginx keeps serving) |
| Usage-metrics push failed | `warn` | LAPI rejected or unreachable `POST /v1/usage-metrics` |
| Poller thread stopped | `notice` | Worker shutdown |
| Config / SHM errors | `err` / `warn` | During `nginx -t` or startup (see messages below) |

**Steady-state polls are intentionally quiet.** With default `crowdsec_poll_interval 10`, the poller runs every 10 seconds but **does not log** when the delta is empty (`0 new, 0 deleted`). That is normal — absence of log lines does not mean polling stopped.

**Verify polling without log noise:**

```bash
# Bouncer last pull timestamp should advance every poll interval
cscli bouncers list

# CrowdSec LAPI access log (path varies by install)
grep 'decisions/stream' /var/log/crowdsec.log | tail -5

# Prometheus (if crowdsec_metrics is enabled on a location)
curl -s http://127.0.0.1/crowdsec-metrics | grep -E 'crowdsec_lapi_stream|crowdsec_appsec_'
```

Look for `ngx_http_crowdsec_module/<version>` as the User-Agent on stream and usage-metrics requests (not `ureq`).

**Usage metrics** — pushed every `crowdsec_usage_metrics_interval` seconds (default 900). There is no success log on each push; check LAPI for `POST /v1/usage-metrics` or CrowdSec Console remediation metrics. Pending counters are flushed on worker shutdown/reload.

**Common config warnings at `nginx -t`:**

- `crowdsec_url is not set` / `crowdsec_api_key is not set` — emitted when any location has `crowdsec on` (or one of URL/key is set) but LAPI settings are incomplete; stream polling is disabled until both are set.
- `failed to allocate usage metrics SHM` — usage-metrics zone too small or exhausted; metrics push disabled until fixed (upgrade to a build with auto-sized zone or increase available SHM).

**Shared memory after upgrade** — if reload fails with a layout/magic mismatch, do a full `nginx` stop/start (not reload only).
