# OPNsense setup

owlnest talks to OPNsense (tested with 26.7) only through its REST API, with a dedicated user.

## 1. User and API key

1. **System → Access → Users → +**: user `owlnest`, a long random password (it is never used to log in),
   no shell.
2. **Effective privileges**: add the ones below (search by name).
3. **API keys → +**: download the key file and put `key` and `secret` in `.env` as `OPNSENSE_KEY` and
   `OPNSENSE_SECRET`.

| Privilege | Used for |
|---|---|
| Lobby: Dashboard, Status: Interfaces, Reporting: Traffic, Diagnostics: System Health | overview, traffic |
| Diagnostics: ARP Table, NDP Table, Netstat, Show States, PF Table IP addresses | device list |
| Interfaces: Hostwatch | device discovery |
| Services: Dnsmasq DNS/DHCP: Settings | names, static IPs (DHCP reservations) |
| Interfaces: Diagnostics: DNS Lookup, Diagnostics: Ping, Diagnostics: Traceroute | names, safety checks |
| Firewall: Aliases, Firewall: Alias: Edit, Firewall: Rules [new] | blocking devices, schedules |
| Diagnostics: Configuration History | revision before every change, backup download |
| VLAN and Assign network ports (both under Interfaces) | VLAN page, VLANs on the map, `opnsense` device driver |
| Firewall: NAT: Destination NAT | port forwards |
| VPN: WireGuard: Configuration, VPN: WireGuard: Status | VPN devices |
| System: Firmware | OPNsense updates |
| System: Trust: Authorities, System: Trust: Certificates | certificates page |

> **Warning.** With these privileges the key can change the firewall and read the private keys in Trust.
> Treat `.env` like the root password of your router.

Leave out a group of privileges if you do not want that feature: the page shows an error, the rest works.

## 2. Block rule and alias (once)

Blocking and schedules use the alias `owlnest_bloccati` and one LAN rule at the top that rejects traffic from it
to anything outside the LAN. Create both with:

```bash
docker compose run --rm owlnest python -m owlnest.prepara
```

The command is idempotent and makes a configuration revision first.

## 3. Name and certificate of the GUI

owlnest verifies the GUI certificate (`OPNSENSE_CA`). Two good options:

- **Recommended:** sign the GUI certificate with the local CA (the same one used for owlnest, OpenWISP and the
  access points). In **System → Trust → Certificates → +** choose *Create a Certificate Signing Request*
  (key type prime256v1), copy the CSR, sign it on the Docker host with
  `CA_DIR=… tools/firma-csr-casa.sh 825 opnsense.home.arpa 192.168.1.1 < request.csr > cert.pem`, paste the
  result back into the same entry, then pick it in **System → Settings → Administration → SSL certificate**.
  Then set `OPNSENSE_CA=/config/ca.pem`.
- Keep the self-signed certificate: export it (**Trust → Certificates → download**), put it in `./config` and
  point `OPNSENSE_CA` to it. Use the name inside the certificate in `OPNSENSE_URL`.

## 4. Optional

- **AdGuard Home** plugin (`os-adguardhome-maxit`): create a user for owlnest in AdGuard and fill `ADGUARD_*`.
  The AdGuard API is plain HTTP: keep it on the LAN.
- **WireGuard**: owlnest adds peers to an existing server instance. Set `OWLNEST_WG_ENDPOINT` if the public
  address cannot be guessed.
