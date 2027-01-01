# Network map, discovery and device drivers

English · [Italiano](network-map.it.md)

The *Network map* page draws how the network is connected. It works without extra setup, but only from what owlnest
already knows (OPNsense and the access points). Switch ports, device identification, discovery and device logins need
the **probe**: two small services that run on the Docker host, outside the container.

What has and has not been tried on real devices is listed [at the end](#what-has-been-tried).

## 1. Install the probe

You need a Linux host with systemd, on the same LAN as the devices. The probe runs as root (ARP, LLDP, `nmap -O` and
`ping -f` need it) and uses only the Python standard library.

From the owlnest folder on the Docker host, after `docker compose up -d`:

```bash
sudo tools/installa_sonda.sh "$PWD"
systemctl status owlnest-sonda.path owlnest-scoperta.path   # both "active (waiting)"
```

- Always pass the **absolute** path of the folder that holds `.env` and `data/`. Without it the script assumes
  `/opt/owlnest`. If you move the folder, run it again.
- The script installs `nmap` and `traceroute` with `apt-get` if they are missing. On a distribution without `apt`,
  install them first. It also needs `python3`, `ping`, `ip` and, for SSH logins, the `ssh` client.
- Searches start only when you press a button: owlnest writes a request in `data/`, systemd sees the file
  and starts the probe, the probe writes the result back in `data/`.

| Service | Runs | Used by |
|---|---|---|
| `owlnest-sonda` | `tools/sonda_porte.py` | *Rebuild the map*, *Find switch ports*, *Identify devices* |
| `owlnest-scoperta` | `tools/scoperta.py` | *Discover the network*, *Analyse*, *Save and test*, port VLANs |
| `owlnest-annunci` | `tools/ascolta_annunci.py` | device names; always running, it listens and asks for names over mDNS every 5 minutes |

Install the probe **before** using these buttons. Without it the request stays in `data/` and the page keeps waiting;
a discovery request also contains the logins owlnest knows, and only the probe deletes it.

If something does not start: `journalctl -u owlnest-sonda -u owlnest-scoperta`.

To remove the probe:

```bash
sudo systemctl disable --now owlnest-sonda.path owlnest-scoperta.path owlnest-annunci.service
sudo rm /etc/systemd/system/owlnest-sonda.* /etc/systemd/system/owlnest-scoperta.* /etc/systemd/system/owlnest-annunci.service
sudo systemctl daemon-reload
```

### Names announced by devices

A device without a name in OPNsense takes the name it announces instead of its vendor or MAC. The sources, in order:
mDNS, DHCP request, UPnP, NetBIOS and the name in the certificate of its HTTPS page. The card says which one was used. If you rename it, the announced name stays in small print under the title of its card.

Announcements do not cross VLANs. To hear the other VLANs too, run the same script on a machine that receives their
traffic, for example a Proxmox node, on the network card that carries the VLANs. Copy the `tools/` folder there and run
as root, in a systemd service:

```bash
python3 tools/ascolta_annunci.py --interfaccia nic0 --file /var/lib/owlnest-annunci.json \
  --invia root@192.0.2.10:/opt/owlnest/data/annunci-node1.json --vlan
```

With `--vlan` it also asks for names in the mapped VLANs, those with an address on OPNsense, without taking an address
there. *Discover the network* scans the same VLANs through the router, if the firewall allows it.

owlnest reads every `data/annunci*.json` file. It needs an SSH key for the owlnest machine.

## 2. Read the map

- **Solid line**: measured (traffic seen on that switch port, MAC table of a switch, Wi‑Fi association) or taken from
  the host inventory, including the cables you declare there. A measurement wins over a declared cable.
- **Dashed line**: inferred, for example the only free port left for the only switch without a place.
- **Dotted coloured line**: the device is on a VLAN; colour and number say which one.
- **Box**: devices on the same switch port. **Cloud**: devices on the same Wi‑Fi network of an access point.
- **Unmanaged switch**: several devices share one port and no known switch explains it.
- **Unknown device**: a port has a cable, but owlnest did not recognise what is behind it.
- **Not placed**: owlnest has no measurement, so it draws no line.

Devices that are offline are not drawn. Click any symbol except Internet to open its card. The *edit* button next to the
name changes the name shown in owlnest only: nothing is written to OPNsense or to the device.

### Switch ports

*Rebuild the map* reads the port counters of the switches, sends a burst of traffic (about 3 MB) to each online device
and looks at which ports it goes in and out of. This gives a MAC table even for home switches that do not expose one.
It takes a few minutes and the network may slow down. One burst also goes to the gateway of the WAN, or to `1.1.1.1` if
owlnest does not know it, to find switches on the way to the Internet.

OpenWrt access points with at least two cables are measured too, with a few pings per device.

Two families of switches are supported:

- **Zyxel XGS1250 and similar**, one switch: put its address and password in `.env`, without quotes, then run
  `docker compose up -d`.

  ```
  SWITCH_ZYXEL_URL=http://192.0.2.2
  SWITCH_ZYXEL_PASSWORD=...
  ```
- **Netgear Plus (GS105E and similar)**: found by broadcast, no password needed to read. They must be on the same LAN
  as the probe.

The result is more reliable when at least four devices answer.

### Identify devices

Scans the online devices with nmap and adds system, role, open services and links to web interfaces to their cards.
Phones often have no open port, so nothing is found for them.

### When the search runs

After the first search, owlnest repeats it on its own: within a few minutes when a cable moves (a port of an access point
goes up or down, or a network device appears behind another NIC of a Proxmox node) and every 6 hours in any case. It takes
about 3 minutes and sends a few MB of test traffic to each device.

### Virtual machines and cables from a Proxmox node (recommended)

`tools/nodo.py` runs as a service on a Proxmox node, only reads, and keeps owlnest up to date on its own: which node hosts
which guest, and which MAC address sits behind each physical NIC (the bridge of a node is a switch). With it no cable of
that node has to be declared by hand. It needs `nodo.py`, `inventario.py`, `ascolta_annunci.py`, `cerca_nomi.py` and `scoperta.py` in the same folder.

```bash
nodo.py --file /var/lib/owlnest-nodo.json --invia root@192.0.2.10:/opt/owlnest/data/nodo-NAME.json
```

### Virtual machines and cables by hand (optional)

`tools/inventario.py` runs as root on a Proxmox node, reads the whole cluster with `pvesh` and prints which host runs
which guest. Cables that no software can read are declared by hand with `--cavo host.nic=switch:port`, using the switch
name shown on the map.

```bash
python3 inventario.py --cavo node1.nic0=switch1:1 | ssh root@192.0.2.10 'cat > /opt/owlnest/data/inventario.json'
```

`--linux` adds a KVM host that is not Proxmox; see the header of the script. The inventory is a snapshot: run it again
after a change.

## 3. Discover the network

*Discover the network* looks for every device on the networks of the probe's machine, in blocks of /24. It can take from
minutes to hours. After 3 hours it starts no new scan block, but finishes the remaining phases.

1. hosts: ARP, ICMP and TCP (nmap)
2. announcements: mDNS, SSDP/UPnP, LLDP and CDP
3. services, operating system and web page titles
4. SNMP v2c, trying the communities `public` and `private`: ports, VLANs, MAC table, LLDP neighbours
5. traceroute
6. logins: the ones owlnest already has and the ones you saved

A MAC table read through SNMP or SSH places devices on the map without the bursts of traffic. LLDP and CDP packets heard
directly, and the traceroute result, are saved in `data/scoperta.json` but not drawn yet.

Network devices that owlnest found but could not read appear under **Devices to analyse**. Enter an SSH login, a web
login or an SNMP community and press *Analyse*. Over SSH owlnest only runs commands that read.

## 4. Device drivers

A driver knows how to log in to one type of device and read its ports and VLANs.

| Driver | Devices | Login | Reads | Changes port VLANs |
|---|---|---|---|---|
| `zyxel-xgs` | Zyxel XGS1250 and similar (web) | password | model, firmware, ports, VLANs, PVID | yes, unless ports are joined in a LAG |
| `netgear-plus` | Netgear Plus (NSDP, same LAN only) | none to read, password to write | model, firmware, ports, VLANs, PVID | yes, up to 8 ports, if 802.1Q is already on |
| `openwrt` | OpenWrt (ubus) | user and password | model, firmware, ports, VLANs, PVID | yes, unless VLANs are built with sub-interfaces such as `lan1.10` |
| `opnsense` | OPNsense (API) | API key and secret | version, interfaces, VLANs, ARP | no |

OPNsense and the access points use the logins already in `.env`. To read VLANs, the OPNsense API user needs the VLAN
privileges in [opnsense.md](opnsense.md).

### Add a login

Click the switch, access point or router on the map, open *Username and password* under *Device login*, fill it in and
press *Save and test*. The box is only on network devices, and stays closed when the login already works. *Detect automatically* works only for devices
that discovery has already recognised; otherwise pick the type.

The login is saved in `.env` as `ACCESSO_<n>_*`, so the container user (uid 10001) must be able to write that file:

```bash
sudo chown 10001 .env && sudo chmod 600 .env
```

From then on run `docker compose` with `sudo`, because your user can no longer read `.env`. You can also leave the
owner as it is and add the `ACCESSO_*` lines by hand: see the end of `.env.example`. To delete a login, remove its lines.

### Change the VLANs of a port

The *Port VLANs* box in the device card shows the untagged VLAN and the tagged VLANs of each port.

> **Warning.** A wrong VLAN on the port you manage the device from cuts you off. Try a port with no cable first, and
> have another way in.

After the change owlnest reads the device again and compares the untagged and tagged VLANs of all its ports. If something
differs, it reports an error that says how the device was left.

- **Zyxel and Netgear**: owlnest writes the previous VLANs back. It cannot do so if the change cut the switch off: then
  use the values in the error to fix it by hand.
- **OpenWrt**: the access point goes back by itself within 30 seconds if owlnest does not confirm. The first VLAN turns on
  filtering on `br-lan` and moves the management address to `br-lan.1`; from then on that access point does not take
  Wi‑Fi networks on their own VLAN from the matrix. The permission needed, and how to give it to access points already
  installed, is in [access-points.md](access-points.md#vlans-of-the-ports).

### Write a driver

One `.py` file in `tools/drivers/` with a `MANIFEST` and a `leggi(ip, cred)` function. The format is described in
[tools/drivers/LEGGIMI.md](../tools/drivers/LEGGIMI.md) (in Italian). To choose it by hand in the card, also add its
name to `DRIVER_NOMI` in `app/owlnest/main.py`. A driver runs as root: read it before you install it.

## 5. Where the logins are

- `.env`: `SWITCH_*` and the logins saved from the device card.
- `data/credenziali.json` (mode 600): the logins entered under *Devices to analyse*. You can delete them from the page.
- `data/scoperta_richiesta.json`: a copy of the known logins, from the moment you press the button until the probe reads it.
- `data/scoperta.json`: no passwords, but it does contain the SNMP communities that worked.
- `data/password.json` (mode 600): the passwords you write on the *Password* page. owlnest only keeps them, it never logs in with them.

Saved passwords are stored in clear text. The *Password* page shows them only after a fresh authenticator code, and the
change log records it. Keep `data/` readable only by people who administer the host.
The drivers do not verify the certificate of the device, and the OpenWrt one falls back to plain HTTP if HTTPS does
not answer: use them only on a LAN you trust.

## What has been tried

| Function | Real devices | Notes |
|---|---|---|
| Switch port search | yes | Zyxel XGS1250-12, Netgear GS105E, one OpenWrt access point with several cables |
| Map drawn from those measurements | partly | recalculated with real data, not yet checked on a running panel |
| Identify devices | yes | about 20 devices |
| Discovery of hosts and services | yes | one home network, about 20 devices; **not tried** on large networks |
| Switch MAC tables and LLDP neighbours over SNMP | **no** | only against a simulated SNMP agent |
| Analysis over SSH | **no** | only the parsing of sample output is tested |
| Reading with the four drivers | yes | Zyxel XGS1250-12, Netgear GS105E, OPNsense 26.7, OpenWrt 25.12 |
| Changing port VLANs, Zyxel | partly | XGS1250-12: tagged VLAN added to a free port. **Not tried**: removing it, changing the untagged VLAN |
| Changing port VLANs, OpenWrt | partly | 25.12: first VLAN, tagged, on a free port. **Not tried**: a Wi‑Fi client using that access point afterwards |
| Changing port VLANs, Netgear | once | GS105E, untagged VLAN on a free port, with an earlier version of the driver |
| Automatic return to the previous VLANs | **no** | OpenWrt: tried on a virtual machine. Zyxel and Netgear: only simulated |
| Installing the probe without `apt` | **no** | |
