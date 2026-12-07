#!/bin/sh
# Sign a CSR with your local CA. The private key stays where the CSR was made (e.g. OPNsense: Trust, "external").
# Usage: CA_DIR=<folder with root.crt, root.key> tools/firma-csr-casa.sh <days> <name1> [name2|IP ...] < request.csr > cert.pem
# The names in the certificate are the ones given here, not those in the CSR. Outputs the certificate only.
set -e
GIORNI=$1; shift
CA=${CA_DIR:-/var/lib/caddy/.local/share/caddy/pki/authorities/local}  # Docker: see README, "Certificates"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat > "$T/req.csr"
openssl req -in "$T/req.csr" -noout -verify >/dev/null 2>&1 || { echo "invalid CSR" >&2; exit 1; }
SAN=""; for n in "$@"; do case "$n" in *[!0-9.]*) SAN="$SAN,DNS:$n";; *) SAN="$SAN,IP:$n";; esac; done
printf "subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" "${SAN#,}" > "$T/ext.cnf"
openssl x509 -req -in "$T/req.csr" -CA $CA/root.crt -CAkey $CA/root.key -extfile "$T/ext.cnf" \
  -set_serial "0x$(openssl rand -hex 16)" -days "$GIORNI" -sha256 2>/dev/null
