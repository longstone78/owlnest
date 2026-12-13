# OpenWISP setup (optional)

OpenWISP (tested with controller 1.3, docker-openwisp) holds the persistent Wi‑Fi settings: owlnest changes
SSID and passwords in the context of a device group, OpenWISP renders the templates and pushes them to every
access point in the group. Without OpenWISP owlnest still shows and controls the APs over ubus, but there is no
central Wi‑Fi, guest network or "Add an access point".

## 1. Templates, group and user

Copy `openwisp/setup_openwisp.py` to the OpenWISP host and run, in the docker-openwisp folder:

```bash
docker compose exec -T -e OWLNEST_ORG=default dashboard python manage.py shell < setup_openwisp.py
```

It creates (or updates) the templates **owlnest Wi‑Fi** and **owlnest Guest**, the device group **owlnest
Wi‑Fi**, two permission groups (the write one can also create templates, for the VLAN networks: whoever holds the token can push any configuration to your APs) and the API user `owlnest`, and prints `OPENWISP_TOKEN`. Run it again any time:
it is idempotent and keeps your SSIDs and passwords.

The Wi‑Fi template expects `radio0` = 2.4 GHz and `radio1` = 5 GHz. owlnest refuses to add an AP whose radios
are different. The guest network is `192.168.60.0/24`, NATed on each AP and isolated from the LAN; edit the
template if that subnet is taken.

> **Known trap (OpenWISP 1.3):** a PATCH of a device group without `templates` empties its templates and removes
> the Wi‑Fi from every AP. owlnest always sends them; keep that in mind if you script OpenWISP yourself.

## 2. Certificate

Give OpenWISP's nginx a certificate signed by the local CA, for the names in `OPENWISP_URL` and
`OPENWISP_AGENT_URL`:

```bash
CA_DIR=… tools/certificato-casa.sh /tmp/ow 825 dashboard.openwisp.home.arpa api.openwisp.home.arpa
```

Copy `fullchain.pem` and `privkey.pem` over the ones docker-openwisp uses (`/etc/letsencrypt/live/<name>/` in the
nginx container volume) and restart nginx. Add both names to your DNS.

## 3. .env

```
OPENWISP_URL=https://api.openwisp.home.arpa
OPENWISP_AGENT_URL=https://dashboard.openwisp.home.arpa
OPENWISP_TOKEN=<printed by the script>
OPENWISP_SHARED_SECRET=<Organizations → your organisation → shared secret>
```
