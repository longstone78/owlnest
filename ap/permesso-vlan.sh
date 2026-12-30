#!/bin/sh
# Let owlnest change the VLANs of the ports of an OpenWrt access point that is already set up.
# Usage, from the owlnest folder: ap/permesso-vlan.sh <ssh-destination> [no]     ("no" takes the permission back)
# It updates the owlnest ACL and adds the group owlnest-vlan to the user of owlnest ($UBUS_HUB_USER, default hub).
# The password, the network and the Wi-Fi stay as they are.
set -e
H="$1"; TOGLI="$2"
[ -n "$H" ] || { echo "usage: $0 <ssh-destination> [no]"; exit 1; }
D=$(cd "$(dirname "$0")/.." && pwd)
val() { [ -f "$D/.env" ] && sed -n "s/^$1=//p" "$D/.env" | tail -n 1 | tr -d "\"'"; }
U=$(val UBUS_HUB_USER); U=${U:-hub}; ID=$(val OWLNEST_ID); ID=${ID:-owlnest}
sed "s/owlnest/$ID/g" "$D/app/owlnest/owlnest.acl.json" | ssh "$H" "cat > /usr/share/rpcd/acl.d/$ID.json"
ssh "$H" "HUBUSER='$U' G='$ID-vlan' TOGLI='$TOGLI' /bin/sh -s" <<'R'
set -e
S=$(uci -q show rpcd | sed -n "s/^rpcd\.\([^.]*\)\.username='$HUBUSER'$/\1/p" | head -n 1)
[ -n "$S" ] || { echo "user $HUBUSER is not on this access point: run ap/setup-ap.sh first"; exit 1; }
for k in read write; do
	uci -q del_list "rpcd.$S.$k=$G" || true
	[ "$TOGLI" = no ] || uci add_list "rpcd.$S.$k=$G"
done
uci commit rpcd
# once the VLANs are on, the address is on br-lan.1: OpenWISP must look at the network "lan", not at the device
if [ "$TOGLI" != no ] && [ "$(uci -q get openwisp.http.management_interface)" = br-lan ]; then
	uci set openwisp.http.management_interface=lan
	uci commit openwisp
	/etc/init.d/openwisp-config restart
fi
/etc/init.d/rpcd restart
[ "$TOGLI" = no ] && echo "$HUBUSER can no longer change the VLANs" || echo "$HUBUSER can now change the VLANs of the ports"
R
