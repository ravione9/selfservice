#!/bin/sh
set -e
TLS_DIR=/etc/nginx/tls
mkdir -p "$TLS_DIR"
if [ ! -s "$TLS_DIR/fullchain.pem" ] || [ ! -s "$TLS_DIR/privkey.pem" ]; then
  echo "[sspr-nginx] No TLS cert in $TLS_DIR — generating self-signed certificate (replace via Admin HTTPS or place PEM files on the host)."
  openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
    -keyout "$TLS_DIR/privkey.pem" \
    -out "$TLS_DIR/fullchain.pem" \
    -subj "/CN=sspr-selfsigned/O=SSPR" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
  chmod 644 "$TLS_DIR/fullchain.pem"
  chmod 600 "$TLS_DIR/privkey.pem"
  # node user in the sspr container (uid 1000) writes certs from Admin GUI
  chown 1000:1000 "$TLS_DIR/fullchain.pem" "$TLS_DIR/privkey.pem" 2>/dev/null || true
fi
exec nginx -g 'daemon off;'