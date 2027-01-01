#!/bin/sh
# Check login and ACL of the owlnest user on an AP. Usage, from the owlnest folder:
#   ap/check-ubus.sh <https://ap-address/ubus> [hostapd-ifname]
U="$1"; IF="${2:-phy0-ap0}"
D=$(cd "$(dirname "$0")/.." && pwd)
set -a; . "$D/.env"; set +a
UBUS_HUB_PASSWORD="${AP_PASSWORD:-$UBUS_HUB_PASSWORD}"   # an AP with its own password: see data/ap_password.json
call(){ curl -s -m 8 --cacert "${OWLNEST_CA_FILE:-$D/config/ca.pem}" "$U" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"call\",\"params\":[\"$1\",\"$2\",\"$3\",${4:-{\}}]}"; }
T=$(call 00000000000000000000000000000000 session login "{\"username\":\"$UBUS_HUB_USER\",\"password\":\"$UBUS_HUB_PASSWORD\"}" | python3 -c 'import json,sys;r=json.load(sys.stdin)["result"];print(r[1]["ubus_rpc_session"] if r[0]==0 else "ERR%s"%r[0])')
echo "login: $T" | sed 's/: [0-9a-f]\{32\}/: ok/'
case "$T" in ERR*) exit 1;; esac
for m in "hostapd.$IF get_clients" "iwinfo devices" "luci-rpc getDHCPLeases" "system board" "hostapd.$IF del_client" "rc init" "file exec" "uci set"; do
  set -- $m
  printf "%-30s %s\n" "$1.$2" "$(call $T $1 $2 | python3 -c 'import json,sys;d=json.load(sys.stdin);r=d.get("result");print("ok" if r and r[0]==0 else (r[0] if r else d.get("error",{}).get("message")))')"
done
