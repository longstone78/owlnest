#!/bin/sh
# Issue a server certificate (new key) signed by your local CA (Caddy's, the one installed in browsers).
# Usage: CA_DIR=<folder with root.crt, root.key> tools/certificato-casa.sh <out-folder> <days> <name1> [name2|IP ...]
# Writes <out-folder>/fullchain.pem and <out-folder>/privkey.pem. Example: the OpenWISP nginx certificate.
set -e
OUT=$1; GIORNI=$2; shift 2
CA=${CA_DIR:-/var/lib/caddy/.local/share/caddy/pki/authorities/local}  # Docker: see README, "Certificates"
mkdir -p "$OUT"; umask 077
SAN=""; for n in "$@"; do case "$n" in *[!0-9.]*) SAN="$SAN,DNS:$n";; *) SAN="$SAN,IP:$n";; esac; done
SAN=${SAN#,}
openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/privkey.pem"
openssl req -new -key "$OUT/privkey.pem" -subj "/CN=$1" -out "$OUT/req.csr"
printf "subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" "$SAN" > "$OUT/ext.cnf"
openssl x509 -req -in "$OUT/req.csr" -CA $CA/root.crt -CAkey $CA/root.key -set_serial "0x$(openssl rand -hex 16)" -days "$GIORNI" -sha256 -extfile "$OUT/ext.cnf" -out "$OUT/cert.pem" 2>/dev/null
cat "$OUT/cert.pem" $CA/root.crt > "$OUT/fullchain.pem"
rm -f "$OUT/req.csr" "$OUT/ext.cnf" "$OUT/cert.pem"
openssl x509 -in "$OUT/fullchain.pem" -noout -subject -enddate -ext subjectAltName | tr '\n' ' '; echo
