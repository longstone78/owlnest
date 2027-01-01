# Mappa della rete, scoperta e driver degli apparati

[English](network-map.md) · Italiano

La pagina *Mappa della rete* disegna com'è collegata la rete. Funziona anche senza altre installazioni, ma solo con
quello che owlnest sa già (OPNsense e access point). Porte degli switch, riconoscimento dei dispositivi, scoperta e
accessi agli apparati richiedono la **sonda**: due piccoli servizi che girano sull'host Docker, fuori dal container.

Che cosa è stato provato su apparati veri, e che cosa no, è scritto [in fondo](#che-cosa-è-stato-provato).

## 1. Installare la sonda

Serve un host Linux con systemd, nella stessa LAN dei dispositivi. La sonda gira come root (lo richiedono ARP, LLDP,
`nmap -O` e `ping -f`) e usa solo la libreria standard di Python.

Dalla cartella di owlnest sull'host Docker, dopo `docker compose up -d`:

```bash
sudo tools/installa_sonda.sh "$PWD"
systemctl status owlnest-sonda.path owlnest-scoperta.path   # entrambi "active (waiting)"
```

- Passa sempre il percorso **assoluto** della cartella che contiene `.env` e `data/`. Senza, lo script usa
  `/opt/owlnest`. Se sposti la cartella, rilancialo.
- Lo script installa `nmap` e `traceroute` con `apt-get`, se mancano. Su una distribuzione senza `apt` installali prima.
  Servono anche `python3`, `ping`, `ip` e, per gli accessi SSH, il client `ssh`.
- Le ricerche partono solo quando premi un pulsante: owlnest scrive una richiesta in `data/`, systemd vede il file e avvia
  la sonda, la sonda scrive il risultato in `data/`.

| Servizio | Esegue | Usato da |
|---|---|---|
| `owlnest-sonda` | `tools/sonda_porte.py` | *Ricostruisci la mappa*, *Cerca le porte*, *Riconosci i dispositivi* |
| `owlnest-scoperta` | `tools/scoperta.py` | *Scopri la rete*, *Analizza*, *Salva e prova*, VLAN delle porte |
| `owlnest-annunci` | `tools/ascolta_annunci.py` | nomi dei dispositivi; è sempre attivo, ascolta e ogni 5 minuti chiede i nomi via mDNS |

Installa la sonda **prima** di usare questi pulsanti. Senza, la richiesta resta in `data/` e la pagina continua ad
aspettare; una richiesta di scoperta contiene anche gli accessi che owlnest conosce, e solo la sonda la cancella.

Se qualcosa non parte: `journalctl -u owlnest-sonda -u owlnest-scoperta`.

Per togliere la sonda:

```bash
sudo systemctl disable --now owlnest-sonda.path owlnest-scoperta.path owlnest-annunci.service
sudo rm /etc/systemd/system/owlnest-sonda.* /etc/systemd/system/owlnest-scoperta.* /etc/systemd/system/owlnest-annunci.service
sudo systemctl daemon-reload
```

### Nomi annunciati dai dispositivi

Un dispositivo senza nome in OPNsense prende il nome con cui si annuncia al posto del produttore o del MAC. Le fonti, in
ordine: mDNS, richiesta DHCP, UPnP, NetBIOS e il nome nel certificato della pagina HTTPS. La scheda dice quale ha usato. Se lo rinomini, il nome annunciato resta in piccolo sotto il titolo della sua scheda.

Gli annunci non passano da una VLAN all'altra. Per sentire anche le altre VLAN, fai girare lo stesso script su una
macchina che ne riceve il traffico, per esempio un nodo Proxmox, sulla scheda di rete che porta le VLAN. Copia lì la
cartella `tools/` e lancia come root, in un servizio systemd:

```bash
python3 tools/ascolta_annunci.py --interfaccia nic0 --file /var/lib/owlnest-annunci.json \
  --invia root@192.0.2.10:/opt/owlnest/data/annunci-nodo1.json --vlan
```

Con `--vlan` chiede i nomi anche nelle VLAN mappate, cioè quelle con un indirizzo su OPNsense, senza prendere un
indirizzo lì. *Scopri la rete* scansiona le stesse VLAN passando dal router, se il firewall lo permette.

owlnest legge tutti i file `data/annunci*.json`. Serve una chiave SSH verso la macchina di owlnest.

## 2. Leggere la mappa

- **Linea continua**: misurata (traffico visto su quella porta dello switch, tabella MAC di uno switch, associazione
  Wi‑Fi) oppure presa dall'inventario degli host, compresi i cavi che dichiari lì. Una misura vale più di un cavo dichiarato.
- **Linea tratteggiata**: dedotta, per esempio l'unica porta libera rimasta per l'unico switch senza un posto.
- **Linea punteggiata colorata**: il dispositivo è su una VLAN; colore e numero dicono quale.
- **Riquadro**: dispositivi sulla stessa porta di uno switch. **Nuvola**: dispositivi sulla stessa rete Wi‑Fi di un
  access point.
- **Switch non gestito**: più dispositivi stanno sulla stessa porta e nessuno switch conosciuto lo spiega.
- **Apparato sconosciuto**: una porta ha un cavo, ma owlnest non ha riconosciuto che cosa c'è dietro.
- **Non collocati**: owlnest non ha una misura, quindi non disegna nessuna linea.

I dispositivi non attivi non sono disegnati. Clicca un simbolo qualsiasi, tranne Internet, per aprire la sua scheda. Il
pulsante *modifica* accanto al nome cambia solo il nome mostrato in owlnest: niente viene scritto su OPNsense o
sull'apparato.

### Porte degli switch

*Ricostruisci la mappa* legge i contatori delle porte degli switch, manda una raffica di traffico (circa 3 MB) a ogni
dispositivo attivo e guarda da quali porte entra ed esce. Così ottiene una tabella MAC anche dagli switch di casa che
non la espongono. Dura qualche minuto e la rete può rallentare. Una raffica va anche al gateway della WAN, o a `1.1.1.1`
se owlnest non lo conosce, per trovare gli switch sulla strada verso Internet.

Sono misurati anche gli access point OpenWrt con almeno due cavi, con pochi ping per dispositivo.

Sono supportate due famiglie di switch:

- **Zyxel XGS1250 e simili**, un solo switch: metti indirizzo e password in `.env`, senza apici, poi lancia
  `docker compose up -d`.

  ```
  SWITCH_ZYXEL_URL=http://192.0.2.2
  SWITCH_ZYXEL_PASSWORD=...
  ```
- **Netgear Plus (GS105E e simili)**: trovati in broadcast, per la lettura non serve la password. Devono stare nella
  stessa LAN della sonda.

Il risultato è più affidabile quando rispondono almeno quattro dispositivi.

### Riconoscere i dispositivi

*Riconosci i dispositivi* li scansiona con nmap e aggiunge alla scheda sistema, ruolo, servizi aperti e link alle
interfacce web. I telefoni spesso non hanno porte aperte, quindi per loro non trova niente.

### Quando parte la ricerca

Dopo la prima ricerca owlnest la ripete da solo: entro pochi minuti quando un cavo si sposta (una porta di un access point
si accende o si spegne, o un apparato di rete compare dietro un'altra scheda di un nodo Proxmox) e comunque ogni 6 ore.
Dura circa 3 minuti e manda a ogni dispositivo pochi MB di traffico di prova.

### Macchine virtuali e cavi da un nodo Proxmox (consigliato)

`tools/nodo.py` gira come servizio su un nodo Proxmox, legge soltanto e tiene aggiornato owlnest da solo: quale nodo ospita
quale macchina e quale MAC sta dietro ogni scheda fisica (il ponte di un nodo è uno switch). Così i cavi di quel nodo non
si dichiarano a mano. Servono `nodo.py`, `inventario.py`, `ascolta_annunci.py`, `cerca_nomi.py` e `scoperta.py` nella stessa cartella.

```bash
nodo.py --file /var/lib/owlnest-nodo.json --invia root@192.0.2.10:/opt/owlnest/data/nodo-NOME.json
```

### Macchine virtuali e cavi (facoltativo)

`tools/inventario.py` gira come root su un nodo Proxmox, legge tutto il cluster con `pvesh` e scrive quale host ospita
quale macchina. I cavi che nessun software può leggere si dichiarano a mano con `--cavo host.nic=switch:porta`, usando
il nome dello switch che compare sulla mappa.

```bash
python3 inventario.py --cavo nodo1.nic0=switch1:1 | ssh root@192.0.2.10 'cat > /opt/owlnest/data/inventario.json'
```

`--linux` aggiunge un host KVM che non è Proxmox: vedi l'intestazione dello script. L'inventario è una fotografia:
rilancialo dopo una modifica.

## 3. Scoprire la rete

*Scopri la rete* cerca ogni dispositivo nelle reti della macchina su cui gira la sonda, a blocchi di /24. Può durare da
qualche minuto a ore. Dopo 3 ore non comincia altri blocchi di scansione, ma completa le fasi rimaste.

1. host: ARP, ICMP e TCP (nmap)
2. annunci: mDNS, SSDP/UPnP, LLDP e CDP
3. servizi, sistema operativo e titoli delle pagine web
4. SNMP v2c, provando le community `public` e `private`: porte, VLAN, tabella MAC, vicini LLDP
5. traceroute
6. accessi: quelli che owlnest ha già e quelli che hai salvato

Una tabella MAC letta via SNMP o SSH colloca i dispositivi sulla mappa senza le raffiche di traffico. I pacchetti LLDP e CDP
ascoltati direttamente e il risultato del traceroute sono salvati in `data/scoperta.json`, ma non ancora disegnati.

Gli apparati di rete trovati ma non letti compaiono in **Dispositivi da analizzare**. Inserisci un accesso SSH, un
accesso web o una community SNMP e premi *Analizza*. Via SSH owlnest lancia solo comandi di lettura.

## 4. Driver degli apparati

Un driver sa entrare in un tipo di apparato e leggerne porte e VLAN.

| Driver | Apparati | Accesso | Legge | Cambia le VLAN delle porte |
|---|---|---|---|---|
| `zyxel-xgs` | Zyxel XGS1250 e simili (web) | password | modello, firmware, porte, VLAN, PVID | sì, tranne se ci sono porte unite (LAG) |
| `netgear-plus` | Netgear Plus (NSDP, solo nella stessa LAN) | nessuno per leggere, password per scrivere | modello, firmware, porte, VLAN, PVID | sì, fino a 8 porte, se 802.1Q è già acceso |
| `openwrt` | OpenWrt (ubus) | utente e password | modello, firmware, porte, VLAN, PVID | sì, tranne se le VLAN sono fatte con sottointerfacce come `lan1.10` |
| `opnsense` | OPNsense (API) | chiave e segreto API | versione, interfacce, VLAN, ARP | no |

OPNsense e access point usano gli accessi già presenti in `.env`. Per leggere le VLAN, l'utente API di OPNsense deve
avere i privilegi VLAN indicati in [opnsense.md](opnsense.md) (in inglese).

### Aggiungere un accesso

Clicca lo switch, l'access point o il router sulla mappa, apri *Utente e password* in *Accesso al dispositivo*, compila
e premi *Salva e prova*. Il riquadro c'è solo sugli apparati di rete, e resta chiuso se l'accesso già funziona. *Riconosci da solo* funziona
solo per gli apparati già riconosciuti dalla scoperta; negli altri casi scegli il tipo.

L'accesso è salvato in `.env` come `ACCESSO_<n>_*`, quindi l'utente del container (uid 10001) deve poter scrivere quel
file:

```bash
sudo chown 10001 .env && sudo chmod 600 .env
```

Da quel momento lancia `docker compose` con `sudo`, perché il tuo utente non può più leggere `.env`. In alternativa
lascia il proprietario com'è e aggiungi a mano le righe `ACCESSO_*`: vedi la fine di `.env.example`. Per eliminare un
accesso, togli le sue righe.

### Cambiare le VLAN di una porta

Il riquadro *VLAN delle porte* nella scheda mostra la VLAN senza tag e quelle con tag di ogni porta.

> **Attenzione.** Una VLAN sbagliata sulla porta da cui gestisci l'apparato ti taglia fuori. Prova prima una porta
> senza cavo, e tieni pronta un'altra strada per entrare.

Dopo la modifica owlnest rilegge l'apparato e confronta le VLAN con e senza tag di tutte le sue porte. Se qualcosa non
coincide, dà un errore che dice com'è rimasto l'apparato.

- **Zyxel e Netgear**: owlnest riscrive le VLAN di prima. Non può farlo se la modifica ha tagliato fuori lo switch: in
  quel caso sistemalo a mano con i valori riportati nell'errore.
- **OpenWrt**: l'access point torna da solo a prima entro 30 secondi se owlnest non conferma. La prima VLAN accende il
  filtro su `br-lan` e sposta l'indirizzo di gestione su `br-lan.1`; da quel momento quell'access point non accetta più
  dalla matrice le reti Wi‑Fi su VLAN. Il permesso necessario, e come darlo agli access point già installati, è in
  [access-points.md](access-points.md#vlans-of-the-ports) (in inglese).

### Scrivere un driver

Un file `.py` in `tools/drivers/` con un `MANIFEST` e una funzione `leggi(ip, cred)`. Il formato è descritto in
[tools/drivers/LEGGIMI.md](../tools/drivers/LEGGIMI.md). Per poterlo scegliere a mano nella scheda, aggiungi anche il
suo nome a `DRIVER_NOMI` in `app/owlnest/main.py`. Un driver gira come root: leggilo prima di installarlo.

## 5. Dove stanno gli accessi

- `.env`: `SWITCH_*` e gli accessi salvati dalla scheda del dispositivo.
- `data/credenziali.json` (permessi 600): gli accessi inseriti in *Dispositivi da analizzare*. Si eliminano dalla pagina.
- `data/scoperta_richiesta.json`: una copia degli accessi noti, da quando premi il pulsante a quando la sonda la legge.
- `data/scoperta.json`: niente password, ma contiene le community SNMP che hanno funzionato.
- `data/password.json` (permessi 600): le password che scrivi nella pagina *Password*. owlnest le conserva e basta, non le usa per entrare.

Le password salvate sono in chiaro nei file. La pagina *Password* le mostra solo dopo un codice nuovo dell'app di
autenticazione, e il registro lo annota. Lascia leggere `data/` solo a chi amministra l'host.
I driver non verificano il certificato dell'apparato, e quello OpenWrt ripiega su HTTP in chiaro se HTTPS non risponde:
usali solo in una LAN di cui ti fidi.

## Che cosa è stato provato

| Funzione | Apparati veri | Note |
|---|---|---|
| Ricerca delle porte degli switch | sì | Zyxel XGS1250-12, Netgear GS105E, un access point OpenWrt con più cavi |
| Mappa disegnata da quelle misure | in parte | ricalcolata con dati veri, non ancora controllata su un pannello in funzione |
| Riconoscimento dei dispositivi | sì | circa 20 dispositivi |
| Scoperta di host e servizi | sì | una rete domestica, circa 20 dispositivi; **non provata** su reti grandi |
| Tabelle MAC e vicini LLDP degli switch via SNMP | **no** | solo con un agente SNMP simulato |
| Analisi via SSH | **no** | è provata solo la lettura di output di esempio |
| Lettura con i quattro driver | sì | Zyxel XGS1250-12, Netgear GS105E, OPNsense 26.7, OpenWrt 25.12 |
| Modifica delle VLAN delle porte, Zyxel | in parte | XGS1250-12: VLAN con tag aggiunta a una porta libera. **Non provato**: toglierla, cambiare la VLAN senza tag |
| Modifica delle VLAN delle porte, OpenWrt | in parte | 25.12: prima VLAN, con tag, su una porta libera. **Non provato**: un dispositivo Wi‑Fi che usa poi quell'access point |
| Modifica delle VLAN delle porte, Netgear | una volta | GS105E, VLAN senza tag su una porta libera, con una versione precedente del driver |
| Ritorno automatico alle VLAN di prima | **no** | OpenWrt: provato su una macchina virtuale. Zyxel e Netgear: solo simulato |
| Installazione della sonda senza `apt` | **no** | |
