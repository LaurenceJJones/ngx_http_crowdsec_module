#!/usr/bin/env bash
# Supply the host symbols used by the module's Rust test executable.
set -euo pipefail

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
find "${NGINX_BUILD_DIR:?}" -name '*.o' -print0 | xargs -0 ld -r -o "$tmp/nginx.o"
# The Rust test harness provides main, and ngx_modules comes from NGINX.
objcopy --redefine-sym main=ngx_main "$tmp/nginx.o"
cargo rustc --locked --no-default-features --tests -- --emit="link=$tmp/tests" \
    -C "link-args=$tmp/nginx.o -lcrypt -lpcre2-8 -lssl -lcrypto -lz"
"$tmp/tests" "$@"
