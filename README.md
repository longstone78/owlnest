# owlnest

**One simple panel for a home or small-office network built on OPNsense, OpenWrt access points and OpenWISP.**

OPNsense, OpenWrt and OpenWISP are powerful, but every change means three different interfaces. owlnest puts the
everyday tasks in one place, with the simplicity of a consumer router: see who is connected, give a device a fixed
IP, pause the Internet for the kids at night, open a port, add a phone to the VPN, change the Wi‑Fi password on
every access point at once, update firmware, keep an eye on certificates.

It does not replace or modify any of them: it only uses their official APIs. Whatever owlnest sets stays visible
and editable in OPNsense and OpenWISP.

English · [Italiano](README.it.md)

![Updates](docs/screenshots/updates.png)

## Features

| Area | What you can do | Through |
|---|---|---|
| Overview | Internet, devices, access points, router health at a glance; WAN traffic over 24 hours, 7 and 30 days | OPNsense (RRD), ubus |
| Home network | every device (DHCP, ARP, Wi‑Fi clients) with name, IP, AP, signal; free device names (the DNS name is kept, or derived for a new one); fixed IP; block Internet | OPNsense Dnsmasq + firewall alias |
| Network map | how devices, switches, access points and virtual machines are connected, with switch ports and VLANs; what was not measured is listed as *Not placed* instead of guessed. Switch ports need the [probe](docs/network-map.md) | OPNsense, ubus, probe |
| Network discovery | finds every device (ARP, nmap, mDNS, SSDP, LLDP/CDP, SNMP, traceroute), identifies system and services, lists the network devices it could not read and asks for a login. **SNMP MAC tables and SSH logins not tried on real devices** | probe |
| Switches and other devices | ports, speed and VLANs of Zyxel XGS, Netgear Plus, OpenWrt and OPNsense; change the VLANs of a port (not on OPNsense). **Changing them is only partly tried on real devices** | [device drivers](docs/network-map.md#4-device-drivers) |
| Schedules and protection | time slots without Internet; AdGuard parental filter and blocked services (TikTok, games…); per device or as reusable profiles | firewall alias, AdGuard Home |
| Wi‑Fi | one main network on every AP (802.11k/v; 802.11r optional for each network), password, QR code and printable sheet for every active network, guest network isolated from the LAN; hidden SSID, WPA2 / WPA2+WPA3 / WPA3, 2.4 or 5 GHz only | OpenWISP templates |
| VLAN networks | extra Wi‑Fi networks, each on its own VLAN, assigned AP by AP from a matrix. The AP only bridges: create the VLAN from the VLAN page or on your router, and tag the switch ports (tagged frames are also visible to the other `br-lan` ports) | one OpenWISP template per network |
| VLAN and DHCP | create a VLAN on OPNsense with its own DHCP range and Internet-only firewall rules, and remove it; change the DHCP range of the LAN and of those VLANs; internal IPv6 per network (**to be tested**) | OPNsense |
| Access points | channel, width and power per radio; live clients, move a client to another AP/band (802.11v), disconnect, channel scan, automatic channel choice when a network is on several APs, reboot, add a new AP with one command | ubus (rpcd) |
| Presence | every known device appears in Home Assistant as `device_tracker.owlnest_<name>_<end of MAC>` (home / not_home, with a grace delay), to arm the alarm when no phone is home. **To be tested** | MQTT discovery |
| Events | Wi‑Fi connects and disconnects, OpenWISP alerts | OpenWISP monitoring |
| Diagnostics | read-only check of how the network works and of its security | all sources |
| Port forwards | open/pause/close ports, only to devices with a fixed IP | OPNsense NAT |
| VPN | add a phone or laptop to WireGuard with a QR code (private key never stored) | OPNsense WireGuard |
| Updates and backups | OPNsense minor updates; AP firmware rebuilt with the same packages (`owut`); config.xml backup | OPNsense, owut |
| Certificates | one local CA for the house; expiry monitoring; OPNsense Trust | Caddy CA, OPNsense Trust |
| Device passwords | the device logins owlnest knows and the ones you write down, shown only after a fresh authenticator code | `.env`, `data/` |
| Safety | 2FA login, fresh code for sensitive actions, change log, config revision + automatic rollback | — |

Interface in English and Italian.

## How it works

```
browser ──HTTPS──> Caddy (local CA) ──> owlnest (FastAPI + SQLite)
                                          ├── OPNsense REST API      firewall, DHCP/DNS, NAT, WireGuard, firmware, Trust
                                          ├── AdGuard Home API       per-device protection (optional)
                                          ├── OpenWISP REST API      Wi‑Fi templates and device group (optional)
                                          └── ubus JSON-RPC per AP   live state and instant actions

probe on the Docker host (optional, systemd) <── files in data/ ──> owlnest
  └── nmap, SNMP, SSH, switch web pages and NSDP      switch ports, discovery, device drivers
```

Rule of thumb: persistent settings live in the system that applies them (OPNsense config, OpenWISP templates,
AdGuard). owlnest stores only what none of them has: friendly names, schedules, its change log.

## Requirements

- OPNsense 26.x with an API user (see [docs/opnsense.md](docs/opnsense.md))
- OpenWrt 25.12 access points with `rpcd`/`uhttpd-mod-ubus` (default) and full `wpad` ([docs/access-points.md](docs/access-points.md))
- Optional: OpenWISP 1.3 ([docs/openwisp.md](docs/openwisp.md)), AdGuard Home plugin on OPNsense
- A Linux host with Docker Compose on the LAN (an LXC container or small VM is enough: owlnest uses ~100 MB RAM)
- Optional, for switch ports, discovery and device logins: systemd and root on that host ([docs/network-map.md](docs/network-map.md))

## Install

```bash
git clone https://github.com/<you>/owlnest.git && cd owlnest
cp .env.example .env && chmod 600 .env
mkdir -p config data && sudo chown 10001 data && cp config/aps.example.json config/aps.json
docker compose build
docker compose run --rm owlnest python -m owlnest.crea_admin   # admin password + 2FA, paste into .env
```

1. Fill in `.env` (every setting is explained there) and list your APs in `config/aps.json`.
2. Prepare OPNsense: [docs/opnsense.md](docs/opnsense.md), then `docker compose run --rm owlnest python -m owlnest.prepara`.
3. Optional: OpenWISP ([docs/openwisp.md](docs/openwisp.md)).
4. Start: `docker compose up -d`, then export the local CA: `docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt config/ca.pem`
   ([docs/certificates.md](docs/certificates.md)) and `docker compose restart owlnest`.
5. Add `OWLNEST_DOMAIN` to your DNS (OPNsense: *Services → Dnsmasq → Hosts*), install the CA on your devices and
   open `https://<OWLNEST_DOMAIN>`.
6. Optional: install the probe for switch ports, network discovery and device logins, from the owlnest folder:
   `sudo tools/installa_sonda.sh "$PWD"` ([docs/network-map.md](docs/network-map.md)).

## Security

owlnest can change your firewall and your access points: keep it on the LAN, never expose it to the internet.
Read [SECURITY.md](SECURITY.md).

## Development

```bash
cd app && python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
python -m pytest -q
```

- Backend: `app/owlnest` (FastAPI). Frontend: `app/owlnest/static` (plain JavaScript, no build step).
- Host tools: `tools` (probe, discovery, device drivers; Python standard library only). They run outside the container.
- The code and the source texts of the interface are in Italian (the project started in Italy). English comes
  from `static/i18n/en.json`: after changing a text run `python3 tools/i18n_estrai.py` to list the missing keys;
  a test fails if one is missing. New languages: add `static/i18n/<code>.json` and a button in `index.html`.

## Status

Built and used on a real home network with a lab of virtual access points. Tested with OPNsense 26.7,
OpenWrt 25.12, OpenWISP 1.3. Issues and pull requests are welcome.

**To be tested:**

- Home Assistant presence over MQTT.
- Internal IPv6 (DHCP page) has only been checked on a test VLAN, never on a real LAN. After switching it off, the router address stays on OPNsense, presumably until reboot.
- Changing the VLANs of a port: tried on one free port each of a Zyxel, a Netgear and an OpenWrt access point; the automatic return to the previous VLANs has never been tried on a real device.
- Discovery: switch MAC tables over SNMP and SSH logins have never been tried on real devices, nor has a large network. Full list in [docs/network-map.md](docs/network-map.md#what-has-been-tried).

## License

Copyright (C) 2026 longstone78. [AGPL-3.0](LICENSE). If you offer a modified owlnest as a service, share your changes.
