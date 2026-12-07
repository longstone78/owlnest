#!/bin/sh
# Re-sign the self-signed certificate of an OpenWrt AP (uhttpd) with your local CA.
# The private key stays on the AP: only the public certificate comes here (px5g cannot make CSRs).
# Usage: CA_DIR=<folder with root.crt, root.key> tools/firma-cert-ap.sh <days> <name1> [name2|IP ...] < uhttpd.crt > fullchain.pem
set -e
GIORNI=$1; shift
CA=${CA_DIR:-/var/lib/caddy/.local/share/caddy/pki/authorities/local}  # Docker: see README, "Certificates"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat > "$T/in.crt"
# px5g may write DER: accept both
openssl x509 -in "$T/in.crt" -out "$T/in.pem" 2>/dev/null || openssl x509 -inform DER -in "$T/in.crt" -out "$T/in.pem"
SAN=""; for n in "$@"; do case "$n" in *[!0-9.]*) SAN="$SAN,DNS:$n";; *) SAN="$SAN,IP:$n";; esac; done
printf "subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" "${SAN#,}" > "$T/ext.cnf"
openssl x509 -in "$T/in.pem" -subj "/CN=$1" -CA $CA/root.crt -CAkey $CA/root.key -clrext -extfile "$T/ext.cnf" \
  -set_serial "0x$(openssl rand -hex 16)" -days "$GIORNI" -sha256 -out "$T/cert.pem" 2>/dev/null
cat "$T/cert.pem" $CA/root.crt
