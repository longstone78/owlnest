# Passaggio di consegne

Stato al 31 dicembre 2026, per chi continua lo sviluppo di owlnest su un'altra piattaforma.
Il repository è pubblico: qui non ci sono indirizzi, nomi della rete di casa o credenziali, e non vanno aggiunti.

## Da dove partire

- `main` è il ramo di riferimento. Per che cosa fa owlnest, i requisiti e l'installazione: [README.it.md](README.it.md).
- Il lavoro del 30-31 dicembre sta nelle PR da 7 a 15, più la presenza in Home Assistant con le coordinate della zona casa. È tutto in un'unica unione, insieme a questo file: se `main` non
  contiene ancora `HANDOFF.md`, parti dal ramo `claude/project-thread-46d9hl`.
- Sul pannello in funzione, al momento del passaggio, manca solo la PR 14 (id dei dispositivi in Home Assistant). La PR 7
  cambia solo le guide. Il resto del codice installato corrisponde a questo.
- Test: `cd app && python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt && python -m pytest -q`.
  Girano anche su GitHub a ogni push e pull request (`.github/workflows/test.yml`). Non servono apparati né segreti.

## Com'è fatto

| Parte | Dove | Note |
|---|---|---|
| Backend | `app/owlnest` | FastAPI; `main.py` ha tutte le API e i lavori periodici |
| Interfaccia | `app/owlnest/static` | JavaScript puro, nessuna compilazione |
| Mappa e nomi | `mappa.py`, `nomi.py`, `merge.py`, `cablaggio.py` | quasi tutte funzioni pure, facili da provare |
| Wi-Fi | `wifi.py`, `reti.py`, `canali.py`, `password_ap.py`, `permesso_vlan.py` | passano da OpenWISP e da ubus |
| OPNsense | `azioni.py`, `servizi.py`, `vlan.py`, `dhcp.py`, `ipv6.py`, `certificati.py` | modifiche con ritorno automatico |
| Home Assistant | `mqtt_ha.py` | MQTT discovery |
| Dati propri | `registro.py` (SQLite) e file JSON in `data/` | tabelle create da sole all'avvio |
| Strumenti sull'host | `tools/` | fuori dal container, solo libreria standard di Python |
| Preparazione di OpenWISP | `openwisp/setup_openwisp.py` | si può rilanciare |

I servizi sull'host (`owlnest-sonda`, `owlnest-scoperta`, `owlnest-annunci`) li installa `tools/installa_sonda.sh`.
`owlnest-nodo`, per un nodo Proxmox, si crea a mano: [docs/network-map.it.md](docs/network-map.it.md).

## Regole decise dal proprietario

- **owlnest deve essere autonomo.** Se un rilevamento, un nome o un collegamento è sbagliato si corregge il codice, non i dati.
- **Un solo nome per apparato** in tutte le pagine. Il nome annunciato in rete si mostra al posto del MAC; se il dispositivo
  viene rinominato, quello annunciato resta in piccolo nella scheda.
- **La scoperta copre tutte le VLAN mappate**, non solo la LAN.
- **802.11r è una scelta per ogni rete, spenta di base.** Un tablet del 2014 non si collegava più quando era acceso.
- **Canali automatici** quando la stessa rete è su più access point. Un canale scelto a mano non si tocca; a 5 GHz solo 36-48.
- **Password diversa per ogni access point**, generata da owlnest.
- **Niente comandi SSH per l'utente sugli access point**: i permessi arrivano tramite OpenWISP.
- Codice, commenti e testi dell'interfaccia sono in italiano. L'inglese sta in `static/i18n/en.json` e un test controlla che non
  manchi niente (`python3 tools/i18n_estrai.py` elenca le chiavi mancanti).

## Installare una versione

1. Copia di ritorno: archivio della cartella e un'etichetta sull'immagine Docker attuale. L'archivio contiene segreti.
2. Aggiorna `app/`, `tools/`, `deploy/` e gli altri file del repository. **Non toccare `.env`, `config/` e `data/`.**
3. `docker compose build && docker compose up -d`. I file di `tools/` girano sull'host: basta copiarli e riavviare
   `owlnest-annunci` se è cambiato.
4. Confronta le impronte dei file installati con quelle del commit e guarda i log.

**Non installare versioni precedenti alla PR 11.** Gli access point hanno ognuno la propria password, in
`data/ap_password.json`. Senza quel file, o con codice più vecchio, owlnest non entra più e va rilanciato `ap/setup-ap.sh`.

## File che non stanno nel repository

| File | A che cosa serve |
|---|---|
| `.env` | tutte le impostazioni e le chiavi: OPNsense, OpenWISP, AdGuard, MQTT, accesso admin e 2FA, accessi agli apparati, coordinate di casa |
| `config/aps.json` | elenco degli access point |
| `config/ca.pem` ed eventuali altri certificati in `config/` | per verificare OPNsense, OpenWISP e access point |
| `data/owlnest.db` | nomi, profili, scelte delle reti, registro |
| `data/ap_password.json` | password di ogni access point: **indispensabile** |
| `data/password.json` | promemoria scritti nella pagina Password (nasce con il primo) |
| `data/credenziali.json` e gli altri JSON in `data/` | accessi trovati dalla scoperta, mappa e cablaggio (alcuni si ricreano da soli) |
| volume Docker `caddy-data` | la CA locale con la sua chiave privata: senza, i dispositivi vanno rifatti fidare |

Il `.env` in uso contiene anche `SWITCH_ZYXEL_URL/_PASSWORD`, `SWITCH_NETGEAR1_*` e `SWITCH_NETGEAR2_*`: un formato più vecchio degli
accessi `ACCESSO_*`, ancora letto dal codice.

Per scrivere codice e lanciare i test non ne serve nessuno. Servono per spostare o ricostruire il pannello in funzione.

## Che cosa resta da fare

**Da provare su apparati veri**
- accendere 802.11r dalla nuova casella e il passaggio di telefoni veri da un access point all'altro;
- mandare a un access point una rete con una password per VLAN tramite OpenWISP;
- VLAN delle porte: scrittura sui Netgear con il driver attuale, togliere una VLAN, cambiare quella senza tag, ritorno automatico;
- stampa del foglio Wi-Fi dal pannello vero e lettura dei QR con un telefono;
- `default_entity_id` (PR 14) con un'entità nuova in Home Assistant.

**Limiti noti**
- Un cavo spostato tra due porte di uno switch Netgear si vede solo alla ricerca successiva, entro 6 ore, o con il pulsante.
- owlnest non mostra la porta WAN di un access point se non fa parte di `br-lan`.
- La porta da cui si gestisce un access point non va cambiata da owlnest: la modifica si annulla da sola.
- Gli access point con sottointerfacce per VLAN (`lan1.10` e simili in ponti separati) non si impostano da owlnest.
- Nelle finestre strette il pulsante "Applica" delle porte può uscire in parte dal riquadro (visto il 30 dicembre, non ricontrollato).
- Un access point senza paese impostato usa quello predefinito del driver, con potenze che possono superare i limiti locali.
