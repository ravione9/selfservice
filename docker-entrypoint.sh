#!/bin/sh
# Do not use set -e — chown on nginx/tls may fail without CAP_CHOWN; app must still start.
TLS_DIR=/app/nginx-tls
if [ -d "$TLS_DIR" ]; then
  chown -R node:node "$TLS_DIR" 2>/dev/null || true
  chmod 775 "$TLS_DIR" 2>/dev/null || chmod 755 "$TLS_DIR" 2>/dev/null || true
fi
if [ "$(id -u)" = "0" ]; then
  exec su node -s /bin/sh -c 'exec "$@"' sh "$@"
fi
exec "$@"