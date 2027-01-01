# owlnest

**Un unico pannello semplice per reti domestiche o piccoli uffici basato su OPNsense, access point OpenWrt e OpenWISP.**

OPNsense, OpenWrt e OpenWISP sono potenti, ma ogni modifica richiede l'uso di tre interfacce diverse. owlnest raggruppa le attività quotidiane in un unico posto, con la semplicità di un router consumer: vedi chi è connesso, assegna un IP fisso, pausa Internet per i figli di notte, apri una porta, aggiungi un telefono alla VPN, cambia la password del Wi‑Fi su tutti gli access point contemporaneamente, aggiorna il firmware e monitora i certificati.

Non sostituisce né modifica nessuno di questi sistemi: utilizza solo le loro API ufficiali. Tutto ciò che owlnest configura rimane visibile e modificabile in OPNsense e OpenWISP.

[English](README.md) · Italiano

![Updates](docs/screenshots/updates.png)

## Funzionalità

| Area | Cosa puoi fare | Tramite |
|---|---|---|
| Panoramica | Internet, dispositivi, access point e stato del router a colpo d'occhio; traffico WAN su 24 ore, 7 e 30 giorni | OPNsense (RRD), ubus |
| Rete domestica | ogni dispositivo (DHCP, ARP, client Wi‑Fi) con nome, IP, AP, segnale; nomi liberi (il nome DNS resta, o viene ricavato per uno nuovo); IP fisso; blocca Internet | OPNsense Dnsmasq + firewall alias |
| Mappa della rete | come sono collegati dispositivi, switch, access point e macchine virtuali, con porte degli switch e VLAN; ciò che non è stato misurato finisce tra i *Non collocati* invece di essere indovinato. Le porte degli switch richiedono la [sonda](docs/network-map.it.md) | OPNsense, ubus, sonda |
| Scoperta della rete | trova ogni dispositivo (ARP, nmap, mDNS, SSDP, LLDP/CDP, SNMP, traceroute), riconosce sistema e servizi, elenca gli apparati di rete che non è riuscita a leggere e chiede un accesso. **Tabelle MAC via SNMP e accessi SSH non provati su apparati veri** | sonda |
| Switch e altri apparati | porte, velocità e VLAN di Zyxel XGS, Netgear Plus, OpenWrt e OPNsense; cambia le VLAN di una porta (non su OPNsense). **La modifica è provata solo in parte su apparati veri** | [driver degli apparati](docs/network-map.it.md#4-driver-degli-apparati) |
| Programmazioni e protezione | fasce orarie senza Internet; filtro genitori AdGuard e servizi bloccati (TikTok, giochi…); per dispositivo o come profili riutilizzabili | firewall alias, AdGuard Home |
| Wi‑Fi | una rete principale su ogni AP (802.11k/v; 802.11r a scelta per ogni rete), password, codice QR e foglio da stampare per ogni rete accesa, rete ospiti isolata dalla LAN; SSID nascosto, WPA2 / WPA2+WPA3 / WPA3, solo 2,4 o 5 GHz | OpenWISP templates |
| Reti su VLAN | altre reti Wi‑Fi, ognuna sulla propria VLAN, assegnate AP per AP da una matrice. L'AP fa solo da ponte: crea la VLAN dalla pagina VLAN o sul router, e tagga le porte degli switch (i pacchetti con tag si vedono anche sulle altre porte di `br-lan`) | un template OpenWISP per rete |
| VLAN e DHCP | crea su OPNsense una VLAN con il suo range DHCP e regole firewall che lasciano uscire solo su Internet, e la elimina; cambia il range DHCP della LAN e di quelle VLAN; IPv6 interno per rete (**da provare**) | OPNsense |
| Access point | canale, larghezza e potenza per radio; client in tempo reale, sposta un client su altro AP/banda (802.11v), disconnetti, scansione canali, canale scelto da solo quando la stessa rete è su più AP, riavvio, aggiungi nuovo AP con un comando | ubus (rpcd) |
| Presenza | ogni dispositivo noto compare in Home Assistant come `device_tracker.owlnest_<nome>_<fine del MAC>` (home / not_home, con ritardo), per armare l'allarme quando nessun telefono è in casa. **Da provare** | MQTT discovery |
| Eventi | collegamenti e scollegamenti Wi‑Fi, avvisi di OpenWISP | OpenWISP monitoring |
| Diagnosi | controllo in sola lettura del funzionamento e della sicurezza della rete | tutte le sorgenti |
| Port forwarding | apri/metti in pausa/chiudi porte, solo per dispositivi con IP fisso | OPNsense NAT |
| VPN | aggiungi un telefono o laptop a WireGuard con codice QR (la chiave privata non viene mai salvata) | OPNsense WireGuard |
| Aggiornamenti e backup | aggiornamenti minori di OPNsense; firmware AP ricostruiti con gli stessi pacchetti (`owut`); backup config.xml | OPNsense, owut |
| Certificati | una CA locale per la casa; monitoraggio scadenza; OPNsense Trust | Caddy CA, OPNsense Trust |
| Password degli apparati | gli accessi che owlnest conosce e quelli che scrivi tu, visibili solo con un codice nuovo dell'app di autenticazione | `.env`, `data/` |
| Sicurezza | login 2FA, codice per azioni sensibili, registro modifiche, revisione config + rollback automatico | — |

Interfaccia in inglese e italiano.

## Come funziona

```
browser ──HTTPS──> Caddy (local CA) ──> owlnest (FastAPI + SQLite)
                                          ├── OPNsense REST API      firewall, DHCP/DNS, NAT, WireGuard, firmware, Trust
                                          ├── AdGuard Home API       per-device protection (optional)
                                          ├── OpenWISP REST API      Wi‑Fi templates and device group (optional)
                                          └── ubus JSON-RPC per AP   live state and instant actions

sonda sull'host Docker (facoltativa, systemd) <── file in data/ ──> owlnest
  └── nmap, SNMP, SSH, pagine web degli switch e NSDP      porte degli switch, scoperta, driver
```

Regola generale: le impostazioni persistenti risiedono nel sistema che le applica (configurazione OPNsense, template OpenWISP, AdGuard). owlnest memorizza solo ciò che nessuno di essi ha: nomi personalizzati, programmazioni e il proprio registro modifiche.

## Requisiti

- OPNsense 26.x con un utente API (vedi [docs/opnsense.md](docs/opnsense.md))
- Access point OpenWrt 25.12 con `rpcd`/`uhttpd-mod-ubus` (default) e `wpad` completo ([docs/access-points.md](docs/access-points.md))
- Opzionale: OpenWISP 1.3 ([docs/openwisp.md](docs/openwisp.md)), plugin AdGuard Home su OPNsense
- Un host Linux con Docker Compose nella LAN (un container LXC o una piccola VM sono sufficienti: owlnest usa circa 100 MB di RAM)
- Opzionale, per porte degli switch, scoperta e accessi agli apparati: systemd e root su quell'host ([docs/network-map.it.md](docs/network-map.it.md))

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
6. Opzionale: installa la sonda per porte degli switch, scoperta della rete e accessi agli apparati, dalla cartella di owlnest: `sudo tools/installa_sonda.sh "$PWD"` ([docs/network-map.it.md](docs/network-map.it.md)).

## Sicurezza

owlnest può modificare il tuo firewall e i tuoi access point: tienilo nella LAN, non esporlo mai a internet. Leggi [SECURITY.md](SECURITY.md).

## Sviluppo

```bash
cd app && python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
python -m pytest -q
```

- Backend: `app/owlnest` (FastAPI). Frontend: `app/owlnest/static` (JavaScript puro, senza build step).
- Strumenti per l'host: `tools` (sonda, scoperta, driver degli apparati; solo libreria standard di Python). Girano fuori dal container.
- Il codice e i testi sorgente dell'interfaccia sono in italiano (il progetto è nato in Italia). L'inglese deriva da `static/i18n/en.json`: dopo aver cambiato un testo, esegui `python3 tools/i18n_estrai.py` per elencare le chiavi mancanti; un test fallirà se ne manca una. Nuove lingue: aggiungi `static/i18n/<code>.json` e un pulsante in `index.html`.

## Stato

Costruito e utilizzato su una rete domestica reale con un laboratorio di access point virtuali. Testato con OPNsense 26.7, OpenWrt 25.12, OpenWISP 1.3. Issue e pull request sono benvenute.

**Da provare:**

- La presenza in Home Assistant via MQTT.
- L'IPv6 interno (pagina DHCP) è stato verificato solo su una VLAN di test, mai su una LAN vera. Dopo lo spegnimento l'indirizzo del router resta su OPNsense, presumibilmente fino al riavvio.
- La modifica delle VLAN di una porta: provata su una porta libera di uno Zyxel, di un Netgear e di un access point OpenWrt; il ritorno automatico alle VLAN di prima non è mai stato provato su un apparato vero.
- La scoperta: tabelle MAC degli switch via SNMP e accessi SSH non sono mai stati provati su apparati veri, e nemmeno una rete grande. Elenco completo in [docs/network-map.it.md](docs/network-map.it.md#che-cosa-è-stato-provato).

## Licenza

Copyright (C) 2026 longstone78. [AGPL-3.0](LICENSE). Se offri una versione modificata di owlnest come servizio, condividi le tue modifiche.
