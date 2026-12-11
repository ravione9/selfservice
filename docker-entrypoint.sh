#!/bin/sh
set -e
# Host nginx/tls files are often root-owned (nginx/openssl). Allow the node user to update PEMs from Admin.
TLS_DIR=/app/nginx-tls
if [ -d "$TLS_DIR" ]; then
  chown -R node:node "$TLS_DIR"
  chmod 775 "$TLS_DIR" 2>/dev/null || chmod 755 "$TLS_DIR"
fi
exec su-exec node "$@"