#!/bin/sh
# Prepare an OpenWrt access point for owlnest over SSH (alternative to the "Add an access point" button):
#   - rpcd user for owlnest ($UBUS_HUB_USER) with the owlnest ACL (read only, + actions, + VLANs of the ports)
#   - /etc/owlnest/firmware.sh (firmware updates with owut) and the local CA in /etc/openwisp/ca.pem
# Usage, from the owlnest folder: ap/setup-ap.sh <ssh-destination> [read|read,act|read,act,vlan]
# The OpenWISP agent is not configured here: use the button in owlnest, or openwisp-config by hand.
set -e
H="$1"; GROUPS="${2:-read,act,vlan}"
[ -n "$H" ] || { echo "usage: $0 <ssh-destination> [read|read,act|read,act,vlan]"; exit 1; }
D=$(cd "$(dirname "$0")/.." && pwd)
set -a; . "$D/.env"; set +a
U=${UBUS_HUB_USER:-hub}
ssh "$H" "cat > /usr/share/rpcd/acl.d/owlnest.json" < "$D/app/owlnest/owlnest.acl.json"
ssh "$H" "mkdir -p /etc/owlnest && cat > /etc/owlnest/firmware.sh && chmod 755 /etc/owlnest/firmware.sh" < "$D/app/owlnest/ap-firmware.sh"
CA="${OWLNEST_CA_FILE:-$D/config/ca.pem}"
[ -f "$CA" ] && ssh "$H" "mkdir -p /etc/openwisp && cat > /etc/openwisp/ca.pem" < "$CA"
printf '%s\n' "$UBUS_HUB_PASSWORD" | ssh "$H" "umask 077; cat > /tmp/.hubpw"
ssh "$H" "GROUPS='$GROUPS' HUBUSER='$U' /bin/sh -s" <<'R'
PW=$(cat /tmp/.hubpw); rm -f /tmp/.hubpw
HASH=$(uhttpd -m "$PW")
for s in $(uci -q show rpcd | sed -n "s/^rpcd\.\([^.]*\)\.username='$HUBUSER'$/\1/p"); do uci delete rpcd.$s; done
S=$(uci add rpcd login)
uci set rpcd.$S.username="$HUBUSER"
uci set rpcd.$S.password="$HASH"
for g in $(echo "$GROUPS" | tr ',' ' '); do uci add_list rpcd.$S.read="owlnest-$g"; uci add_list rpcd.$S.write="owlnest-$g"; done
uci commit rpcd
for f in /usr/share/rpcd/acl.d/owlnest.json /etc/owlnest/firmware.sh /etc/openwisp/ca.pem; do
	[ -f $f ] && { grep -qx $f /etc/sysupgrade.conf || echo $f >> /etc/sysupgrade.conf; }
done
/etc/init.d/rpcd restart
echo "$(uci get system.@system[0].hostname): user $HUBUSER ready, groups $GROUPS"
R
