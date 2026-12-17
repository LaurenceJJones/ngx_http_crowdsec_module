#!/bin/sh
set -e

# Keep the demo usable without provider credentials. Partial configuration fails nginx -t.
if [ -n "$CAPTCHA_SITE_KEY$CAPTCHA_SECRET_KEY$CAPTCHA_SIGNING_KEY" ]; then
    envsubst '${CAPTCHA_SITE_KEY} ${CAPTCHA_SECRET_KEY} ${CAPTCHA_SIGNING_KEY}' \
        < /etc/nginx/captcha.conf.template > /etc/nginx/captcha.conf
else
    : > /etc/nginx/captcha.conf
fi

# Substitute environment variables in nginx.conf
envsubst '${CROWDSEC_BOUNCER_KEY} ${CAPTCHA_SITE_KEY} ${CAPTCHA_SECRET_KEY} ${CAPTCHA_SIGNING_KEY}' < /etc/nginx/nginx.conf.template > /etc/nginx/nginx.conf

# Start nginx
exec nginx -g 'daemon off;'
