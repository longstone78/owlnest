# Access points (OpenWrt)

Tested with OpenWrt 25.12 (x86 VMs with `mac80211_hwsim` and real hardware). The APs are "dumb" access points:
static IP on the LAN, DHCP off, routing done by OPNsense.

Packages: `rpcd`, `uhttpd-mod-ubus` (present by default), `wpad-openssl` or `wpad-mbedtls` (full version, for
802.11r/k/v), `owut` (firmware updates, default in 25.12). With OpenWISP also `openwisp-config` and
`openwisp-monitoring`.

## Adding an access point

**With OpenWISP:** in owlnest, *Wi‑Fi and access points → Add an access point → Create the install command*,
then paste the command into an SSH session on the AP as root. The command is valid for 30 minutes and only once;
it checks its own SHA-256. The script installs the OpenWISP agent, the local CA, the rpcd user and ACL for owlnest
and `/etc/owlnest/firmware.sh`, then registers the AP. Then press *Add to home Wi‑Fi*.

**Without OpenWISP:** from the owlnest folder

```bash
ap/setup-ap.sh root@192.168.1.11 read,act,vlan
```

and add the AP to `config/aps.json` (see `config/aps.example.json`), then `docker compose restart owlnest`.
`read` gives only reading; `act` adds the instant actions (move or disconnect a client, scan, reboot, firmware);
`vlan` lets it change the VLANs of the ports, which means writing the `network` configuration.

An access point set up before `vlan` existed gets it by itself: with OpenWISP, the first time you change a VLAN of its ports owlnest
creates the template `owlnest VLAN`, which only carries the permission file, and assigns it to that AP. No SSH and no password.
Remove the template from the device in OpenWISP to take the permission back. Without OpenWISP (with `no` at the end to take it back):

```bash
ap/permesso-vlan.sh root@192.168.1.11
```

## The password of the owlnest user

Every access point has its own password for the rpcd user, so a leak concerns one device only. A new access point gets it from
the install command. One that still has the common `UBUS_HUB_PASSWORD` gets its own by itself, when it answers and is in OpenWISP:
the template `owlnest Password` carries a script that can only change the password of that user, and the permission to run it.
Until the new password works, owlnest keeps using the old one. Without OpenWISP the common password stays.

The passwords are in `data/ap_password.json` (mode 600): **back it up**. If it is lost, or you go back to an owlnest version
that does not know it, owlnest cannot enter those access points any more: run `ap/setup-ap.sh` again to put back the
common password. `ap/check-ubus.sh` uses the common one; set `AP_PASSWORD` to try another.

## VLANs of the ports

The first change on an AP without VLANs turns on VLAN filtering on `br-lan`: every port stays on VLAN 1 without tag,
and the networks that were on `br-lan` (the address of the AP and its Wi-Fi) move to `br-lan.1`. If owlnest does not
read back exactly what it asked for, or the AP does not answer, the AP goes back by itself within 30 seconds.
To bring a VLAN to a port, set it with tag on the port of the cable towards the router too, and on every switch in between.
From then on this AP does not take Wi-Fi networks on their own VLAN from the owlnest matrix, which needs `br-lan` without filtering.

## What owlnest may do on an AP

The ACL `app/owlnest/owlnest.acl.json` lists every ubus call. The only command it may run is
`/etc/owlnest/firmware.sh controlla|aggiorna|stato` (check, upgrade, status), which wraps `owut`. Any other
`file exec` is refused by rpcd.

## Fast roaming (802.11r)

802.11r lets a device move from one access point to the other without repeating the whole login. It is a choice for each network, in
the "802.11r" column of the network table, and it is off until you turn it on: some old devices do not join a network that uses it.
owlnest remembers the choice, so it also applies to access points you add later. It takes effect when at least two access points
broadcast the network.

It works with WPA2, WPA2+WPA3, WPA3 and with one password per VLAN, and also when one of the access points has the network in its own
configuration instead of the owlnest template: owlnest then adds the 802.11r options to that section through OpenWISP and leaves the
rest alone. Password, security and VLAN must be the same, otherwise that access point is left out. With WPA3 the access points must
reach each other on the network the Wi-Fi is bridged to.

## HTTPS

Out of the box uhttpd has a self-signed certificate. To use the local CA (the private key stays on the AP):

```bash
CA_DIR=… tools/https-ap.sh ap-living-room 192.168.1.11
```

It re-signs the AP certificate, checks it, switches owlnest to `https://` for that AP and turns on the HTTP → HTTPS
redirect.

## Firmware updates

*Updates and backups → Check / Update*. `owut` asks sysupgrade.openwrt.org for an image with the same packages,
verifies and installs it; the configuration is kept and the AP reboots (a few minutes without its Wi‑Fi).
Updating needs a fresh 2FA code. It depends on the public ASU service.
