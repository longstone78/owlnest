#!/bin/sh
# Switch a managed access point to HTTPS with a certificate from your local CA, then tell owlnest.
# Usage, on the Docker host, from the owlnest folder:
#   CA_DIR=<folder with root.crt and root.key> tools/https-ap.sh <name> <ip> [ssh-destination]
# The private key stays on the AP: the self-signed uhttpd certificate is re-signed (see firma-cert-ap.sh).
set -e
NAME=$1; IP=$2; DEST=${3:-root@$IP}
[ -n "$NAME" ] && [ -n "$IP" ] || { echo "usage: $0 <name> <ip> [ssh-destination]"; exit 1; }
D=$(cd "$(dirname "$0")/.." && pwd)
CA_FILE=${OWLNEST_CA_FILE:-$D/config/ca.pem}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT

echo "1/4 signing the certificate of $NAME"
ssh "$DEST" 'test -f /etc/uhttpd.crt.selfsigned || cp /etc/uhttpd.crt /etc/uhttpd.crt.selfsigned; cat /etc/uhttpd.crt.selfsigned' \
  | sh "$D/tools/firma-cert-ap.sh" 825 "$NAME" "$IP" > "$T/fullchain.pem"
openssl x509 -in "$T/fullchain.pem" -noout -subject -enddate | tr '\n' ' '; echo

echo "2/4 installing and checking it"
ssh "$DEST" 'cat > /etc/uhttpd.crt && /etc/init.d/uhttpd restart' < "$T/fullchain.pem"
sleep 2
curl -sf --cacert "$CA_FILE" -o /dev/null -d '{"jsonrpc":"2.0","id":1,"method":"list","params":["00000000000000000000000000000000","*"]}' "https://$IP/ubus" \
  || { echo "HTTPS cannot be verified with $CA_FILE: owlnest stays on http"; exit 1; }

echo "3/4 owlnest now uses https://$IP/ubus"
python3 - "$D" "$IP" <<'PY'
import json, sqlite3, sys
d, ip = sys.argv[1], sys.argv[2]
old, new = f"http://{ip}/ubus", f"https://{ip}/ubus"
p = f"{d}/config/aps.json"; conf = json.load(open(p)); n = 0
for a in conf.get("ap", []):
    if a["url"] == old: a["url"] = new; n += 1
json.dump(conf, open(p, "w"), indent=2)
try:
    db = sqlite3.connect(f"{d}/data/owlnest.db")
    n += db.execute("UPDATE ap_aggiunti SET url=? WHERE url=?", (new, old)).rowcount; db.commit()
except sqlite3.OperationalError:
    pass
print("entries updated:", n)
PY
(cd "$D" && docker compose restart owlnest >/dev/null)

echo "4/4 redirecting http to https on the AP"
ssh "$DEST" 'uci set uhttpd.main.redirect_https=1; uci commit uhttpd; /etc/init.d/uhttpd restart'
echo "done: $NAME on https (certificate valid for 825 days)"
