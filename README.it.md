# owlnest

**Un unico pannello semplice per reti domestiche o piccoli uffici basato su OPNsense, access point OpenWrt e OpenWISP.**

OPNsense, OpenWrt e OpenWISP sono potenti, ma ogni modifica richiede l'uso di tre interfacce diverse. owlnest raggruppa le attività quotidiane in un unico posto, con la semplicità di un router consumer: vedi chi è connesso, assegna un IP fisso, pausa Internet per i figli di notte, apri una porta, aggiungi un telefono alla VPN, cambia la password del Wi‑Fi su tutti gli access point contemporaneamente, aggiorna il firmware e monitora i certificati.

Non sostituisce né modifica nessuno di questi sistemi: utilizza solo le loro API ufficiali. Tutto ciò che owlnest configura rimane visibile e modificabile in OPNsense e OpenWISP.

[English](README.md) · Italiano

![Updates](docs/screenshots/updates.png)

## Funzionalità

| Area | Cosa puoi fare | Tramite |
|---|---|---|
| Panoramica | Internet, dispositivi, access point e stato del router a colpo d'occhio | OPNsense, ubus |
| Rete domestica | ogni dispositivo (DHCP, ARP, client Wi‑Fi) con nome, IP, AP, segnale; rinomina; IP fisso; blocca Internet | OPNsense Dnsmasq + firewall alias |
| Programmazioni e protezione | fasce orarie senza Internet per dispositivo; filtro genitori AdGuard e servizi bloccati (TikTok, giochi…) | firewall alias, AdGuard Home |
| Wi‑Fi | una rete principale su ogni AP (802.11r/k/v), codice QR, rete guest isolata dalla LAN | OpenWISP templates |
| Access point | client in tempo reale, sposta un client su altro AP/banda (802.11v), disconnetti, scansione canali, riavvio, aggiungi nuovo AP con un comando | ubus (rpcd) |
| Presenza | ogni dispositivo noto compare in Home Assistant come `device_tracker` (home / not_home, con ritardo), per armare l'allarme quando nessun telefono è in casa. **Da provare** | MQTT discovery |
| Port forwarding | apri/metti in pausa/chiudi porte, solo per dispositivi con IP fisso | OPNsense NAT |
| VPN | aggiungi un telefono o laptop a WireGuard con codice QR (la chiave privata non viene mai salvata) | OPNsense WireGuard |
| Aggiornamenti e backup | aggiornamenti minori di OPNsense; firmware AP ricostruiti con gli stessi pacchetti (`owut`); backup config.xml | OPNsense, owut |
| Certificati | una CA locale per la casa; monitoraggio scadenza; OPNsense Trust | Caddy CA, OPNsense Trust |
| Sicurezza | login 2FA, codice per azioni sensibili, registro modifiche, revisione config + rollback automatico | — |

Interfaccia in inglese e italiano.

## Come funziona

```
browser ──HTTPS──> Caddy (local CA) ──> owlnest (FastAPI + SQLite)
                                          ├── OPNsense REST API      firewall, DHCP/DNS, NAT, WireGuard, firmware, Trust
                                          ├── AdGuard Home API       per-device protection (optional)
                                          ├── OpenWISP REST API      Wi‑Fi templates and device group (optional)
                                          └── ubus JSON-RPC per AP   live state and instant actions
```

Regola generale: le impostazioni persistenti risiedono nel sistema che le applica (configurazione OPNsense, template OpenWISP, AdGuard). owlnest memorizza solo ciò che nessuno di essi ha: nomi personalizzati, programmazioni e il proprio registro modifiche.

## Requisiti

- OPNsense 26.x con un utente API (vedi [docs/opnsense.md](docs/opnsense.md))
- Access point OpenWrt 25.12 con `rpcd`/`uhttpd-mod-ubus` (default) e `wpad` completo ([docs/access-points.md](docs/access-points.md))
- Opzionale: OpenWISP 1.3 ([docs/openwisp.md](docs/openwisp.md)), plugin AdGuard Home su OPNsense
- Un host Linux con Docker Compose nella LAN (un container LXC o una piccola VM sono sufficienti: owlnest usa circa 100 MB di RAM)

## Installazione

```bash
git clone https://github.com/<you>/owlnest.git && cd owlnest
cp .env.example .env && chmod 600 .env
mkdir -p config data && sudo chown 10001 data && cp config/aps.example.json config/aps.json
docker compose build
docker compose run --rm owlnest python -m owlnest.crea_admin   # password admin + 2FA, incolla in .env
```

1. Compila `.env` (ogni impostazione è spiegata all'interno) ed elenca i tuoi AP in `config/aps.json`.
2. Prepara OPNsense: [docs/opnsense.md](docs/opnsense.md), poi `docker compose run --rm owlnest python -m owlnest.prepara`.
3. Opzionale: OpenWISP ([docs/openwisp.md](docs/openwisp.md)).
4. Avvia: `docker compose up -d`, poi esporta la CA locale: `docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt config/ca.pem` ([docs/certificates.md](docs/certificates.md)) e `docker compose restart owlnest`.
5. Aggiungi `OWLNEST_DOMAIN` al tuo DNS (OPNsense: *Services → Dnsmasq → Hosts*), installa la CA sui tuoi dispositivi e apri `https://<OWLNEST_DOMAIN>`.

## Sicurezza

owlnest può modificare il tuo firewall e i tuoi access point: tienilo nella LAN, non esporlo mai a internet. Leggi [SECURITY.md](SECURITY.md).

## Sviluppo

```bash
cd app && python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
python -m pytest -q
```

- Backend: `app/owlnest` (FastAPI). Frontend: `app/owlnest/static` (JavaScript puro, senza build step).
- Il codice e i testi sorgente dell'interfaccia sono in italiano (il progetto è nato in Italia). L'inglese deriva da `static/i18n/en.json`: dopo aver cambiato un testo, esegui `python3 tools/i18n_estrai.py` per elencare le chiavi mancanti; un test fallirà se ne manca una. Nuove lingue: aggiungi `static/i18n/<code>.json` e un pulsante in `index.html`.

## Stato

Costruito e utilizzato su una rete domestica reale con un laboratorio di access point virtuali. Testato con OPNsense 26.7, OpenWrt 25.12, OpenWISP 1.3. Issue e pull request sono benvenute.

**Da provare:** l'IPv6 interno (pagina DHCP) è stato verificato solo su una VLAN di test, mai su una LAN vera. Dopo lo spegnimento l'indirizzo del router resta su OPNsense, presumibilmente fino al riavvio.

## Licenza

Copyright (C) 2026 longstone78. [AGPL-3.0](LICENSE). Se offri una versione modificata di owlnest come servizio, condividi le tue modifiche.
