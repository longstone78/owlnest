"""Mappa della rete: nodi e collegamenti per disegnarla. Funzione pura, senza rete.

Ricava la struttura da quello che owlnest sa gia': dispositivi, access point, e (se fatta)
la ricerca delle porte degli switch. Un collegamento "certo" e' misurato (porta degli switch, AP a cui
e' associato un client Wi-Fi); l'unico dedotto e' lo switch in linea con Internet. Cio' che non ha una misura va in "non_collocati".
"""


import ipaddress
import re
from collections import Counter

from .nomi import annunciato

# (tipo, espressione su "nome produttore") in ordine di priorita': serve solo a scegliere l'icona.
TIPI = (
    ("telefono", r"iphone|ipad|galaxy|android|pixel|huawei|xiaomi|redmi|oneplus|oppo|motorola|\bsm-[a-z]"),
    ("rete", r"netgear|tp-link|tplink|ubiquiti|avm|fritz|zyxel|openwrt|mikrotik|cisco|aruba|d-link|opnsense|proxmox server"),
    ("server", r"proxmox|synology|qnap|raspberry|homeassistant|gitea|owlnest|server|\bnas\b|\bapi\b|docker|vmware|qemu"),
    ("tv", r"\btv\b|roku|chromecast|bravia|webos|lg elec|sonos|apple tv|firestick|shield"),
    ("stampante", r"printer|stampante|epson|canon|brother|laserjet|officejet"),
    ("iot", r"espressif|tuya|shelly|sonoff|esp32|esp8266|tasmota|ezviz|hikvision|reolink|tapo|ring|nest|wiz|yeelight|eufy|roomba"),
    ("pc", r"macbook|imac|laptop|desktop|\bpc\b|pc[-_ ]|thinkpad|dell|lenovo|asus|msi|intel|realtek|microsoft|windows"),
)


def tipo_dispositivo(nome: str, produttore: str, wifi: bool) -> str:
    t = f"{nome} {produttore}".lower()
    for tipo, rx in TIPI:
        if re.search(rx, t):
            return tipo
    return "telefono" if wifi else "altro"


# ruolo trovato da nmap -> icona (il nome del dispositivo da solo spesso non basta)
ICONA_RUOLO = {"Hypervisor Proxmox VE": "server", "Hypervisor libvirt/KVM": "server", "Host Docker": "server", "Home Assistant": "server",
               "Server di file": "server", "Broker MQTT": "server", "Mac (macOS)": "pc", "Stampante": "stampante"}


def ssid_vlan_da_uci(wireless: dict, rete: dict) -> dict[str, int]:
    """{ssid: vlan} dalla configurazione UCI di un AP: wifi-iface -> interfaccia -> dispositivo (eth0.10, oppure un ponte che ha una porta eth0.10)."""
    ponti = {x.get("name"): x.get("ports") or [] for x in rete.values() if x.get(".type") == "device"}
    ifs = {k: x for k, x in rete.items() if x.get(".type") == "interface"}
    out = {}
    for w in wireless.values():
        if w.get(".type") != "wifi-iface" or not w.get("ssid"):
            continue
        reti = w.get("network") or []
        for nome in [reti] if isinstance(reti, str) else reti:
            dev = (ifs.get(nome) or {}).get("device") or ""
            for d in [dev, *ponti.get(dev, [])]:
                if (m := re.search(r"\.(\d{1,4})$", d)):
                    out.setdefault(w["ssid"], int(m.group(1)))
    return out


def costruisci(disp: list[dict], aps: dict[str, dict], porte: dict | None, opn: str = "OPNsense", lan: str = "",
               riconosciuti: dict | None = None, inventario: dict | None = None,
               vlan: list[dict] | None = None, ssid_vlan: dict | None = None, scoperta: dict | None = None,
               arp: dict[str, str] | None = None) -> dict:
    """aps: {nome: {"ip": str, "online": bool}}; porte: contenuto di porte.json; inventario: inventario.json (host e ospiti);
    arp: {ip: mac}, tutti gli indirizzi di chi ne ha piu' di uno (un router ne ha uno per VLAN, e il suo dispositivo ne mostra uno solo)."""
    hosts = (inventario or {}).get("host") or []
    nodi = {"internet": {"id": "internet", "tipo": "internet", "nome": "Internet", "online": True}}
    if not hosts:   # senza inventario OPNsense e' una scatola sola, come prima
        nodi["opn"] = {"id": "opn", "tipo": "router", "nome": opn, "online": True}
    archi: list[dict] = []

    def arco(da: str, a: str, porta: str = "", certo: bool = True) -> None:
        archi.append({"da": da, "a": a, "porta": porta, "certo": certo})

    p = porte or {}
    switch = p.get("switch") or {}
    risultati = p.get("dispositivi") or {}
    origine = [tuple(x) for x in p.get("origine") or []]
    # Switch "in linea": il traffico verso Internet passa dalle sue porte e non e' il punto di partenza della sonda.
    sonda_su = {o[0] for o in origine}
    in_linea = {f[0] for f in (risultati.get("internet") or {}).get("porte", [])}
    if lan:   # il flood non vede uno switch con molto traffico di fondo: l'indirizzo fuori dalla LAN dice che sta sul lato WAN
        rete = ipaddress.ip_interface(lan).network
        in_linea |= {n for n, v in switch.items() if v.get("ip") and ipaddress.ip_address(v["ip"]) not in rete}
    in_linea -= sonda_su
    mac_dev = {x["mac"].lower(): x for x in disp}
    ip_dev = {**{ip: mac_dev[m.lower()] for ip, m in (arp or {}).items() if m.lower() in mac_dev}, **{x["ip"]: x for x in disp if x.get("ip")}}
    mac_lan = (ip_dev.get(lan.split("/")[0]) or {}).get("mac", "").lower() if lan else ""   # il router, dal lato della LAN
    ospite_router = next((h for h in hosts for g in h.get("guest") or [] for c in g.get("nic") or [] if mac_lan and (c.get("mac") or "").lower() == mac_lan), None)
    # il router puo' essere una VM: allora sta sulla stessa porta del suo host e delle altre VM dell'host
    col_router = [mac_lan, *(x["mac"].lower() for ip, x in ip_dev.items() if ospite_router and ip == ospite_router.get("ip")),
                  *((c.get("mac") or "").lower() for g in (ospite_router or {}).get("guest") or [] for c in g.get("nic") or [])]

    def verso_router(t: dict, dubbi: dict | None = None):
        return next((t[m] for m in col_router if m and m in t), None) or (dubbi or {}).get(mac_lan)

    # uno switch che ha la sonda da una parte e il router dall'altra sta in casa, qualunque indirizzo abbia
    in_linea -= {n for n, v in (p.get("tabelle") or {}).items() if verso_router(v.get("mac") or {}, v.get("dubbi")) not in (None, v.get("sonda"))}
    # La porta da cui esce la sonda sta in tutti i percorsi misurati. Chi risponde senza muovere nessuna porta sta dalla sua stessa parte.
    percorsi = [{tuple(f) for f in r["porte"]} for r in risultati.values() if r.get("visto") and r.get("porte")]
    comuni = set.intersection(*percorsi) if len(percorsi) >= 4 else set()
    porta_sonda = next(iter(comuni)) if len(comuni) == 1 else None
    ip_switch = {v.get("ip"): n for n, v in switch.items() if v.get("ip")}
    ip_ap = {a.get("ip"): n for n, a in aps.items() if a.get("ip")}

    for n in switch:
        nodi[f"sw:{n}"] = {"id": f"sw:{n}", "tipo": "switch", "nome": n, "ip": switch[n].get("ip") or "", "online": True}
    for n, a in aps.items():
        nodi[f"ap:{n}"] = {"id": f"ap:{n}", "tipo": "ap", "nome": n, "ip": a.get("ip", ""), "online": bool(a.get("online"))}

    linea = sorted(n for n in in_linea if n in switch)
    prec = "internet"
    uscite = (risultati.get("internet") or {}).get("uscite") or {}
    for n in linea:   # Internet -> switch in linea
        arco(prec, f"sw:{n}", f"porta {uscite[n]}" if len(linea) == 1 and uscite.get(n) else "", bool(len(linea) == 1 and uscite.get(n)))
        prec = f"sw:{n}"
    if not hosts:
        arco(prec, "opn", "", not linea)
        for n in switch:
            if n in linea:
                continue
            porte_su = [f"porta {o[1]}" for o in origine if o[0] == n]
            if porte_su:   # senza una misura lo switch resta tra i "non collocati": niente linea inventata
                arco("opn", f"sw:{n}", " · ".join(porte_su), True)

    rc_di = lambda mac: ((riconosciuti or {}).get("dispositivi") or {}).get(mac) or {}

    # --- scoperta: tabelle MAC lette dagli switch (SNMP o SSH): dicono con certezza su quale porta sta un MAC ---
    sh = (scoperta or {}).get("host") or {}
    righe = []
    for ip, h in sh.items():
        fonte = h.get("snmp") or h.get("ssh") or (h.get("driver") or {}).get("dati") or {}
        if not fonte.get("fdb"):
            continue
        sid = f"sw:{ip_switch[ip]}" if ip in ip_switch else f"sw:{ip}"
        if sid not in nodi:   # uno switch che owlnest non conosceva
            nodi[sid] = {"id": sid, "tipo": "switch", "nome": (h.get("snmp") or {}).get("nome") or ip, "ip": ip, "online": True}
        su = {l.get("porta_locale") for l in (h.get("snmp") or {}).get("lldp", [])}   # porte verso altri switch: li' i MAC sono di passaggio
        righe += [(sid, e["porta"], e["mac"].lower(), e.get("vlan"), e["porta"] in su) for e in fonte["fdb"]]
    per_porta = Counter((r[0], r[1]) for r in righe)
    fdb_di: dict[str, tuple] = {}
    for sid, porta, mac, v, uplink in sorted(righe, key=lambda r: per_porta[(r[0], r[1])]):
        if not uplink:
            fdb_di.setdefault(mac, (sid, porta, v))

    # --- un solo metodo per tutti: ogni switch (e ogni AP con piu' cavi) ha una tabella {mac: porta}, letta da lui o misurata dalla sonda ---
    # Chi non sta sulla porta verso il router sta dietro lo switch; tra piu' switch in fila vale l'ultimo, quello con meno apparati dietro.
    tab: dict[str, dict[str, str]] = {}
    for sid, porta, mac, _, _ in righe:
        tab.setdefault(sid, {}).setdefault(mac, str(porta))
    for n, v in (p.get("tabelle") or {}).items():
        if n in switch:
            tab[f"sw:{n}"] = {**{m.lower(): str(q) for m, q in (v.get("mac") or {}).items()}, **tab.get(f"sw:{n}", {})}
    tab_ap = {f"ap:{n}": v for n, v in (p.get("ap") or {}).items() if n in aps}
    tab.update({k: {m.lower(): q for m, q in (v.get("porte") or {}).items()} for k, v in tab_ap.items()})
    porta_su: dict[str, str] = {}   # {nodo: porta verso il router}
    for nid, t in tab.items():
        su = verso_router(t, {m: str(q) for m, q in (((p.get("tabelle") or {}).get(nid[3:]) or {}).get("dubbi") or {}).items()})
        if not su and nid in tab_ap:   # il router non risponde agli AP: stanno dalla sua parte gli apparati che uno switch vede altrove rispetto all'AP
            io = (ip_dev.get(tab_ap[nid].get("ip")) or {}).get("mac", "").lower()
            altrove = {m for sid, x in tab.items() if sid not in tab_ap and io in x and verso_router(x) not in (None, x[io]) for m, q in x.items() if q != x[io]}
            if not altrove and (risultati.get(io) or {}).get("visto") and not risultati[io].get("porte"):
                altrove = {m for m, r in risultati.items() if r.get("porte")}
            oltre = Counter(q for m, q in t.items() if m in altrove)
            su = next((q for q, c in oltre.most_common(1) if c >= 2 and c > 0.6 * sum(oltre.values())), None)
        if su:
            porta_su[nid] = su
    dietro = {nid: {m: q for m, q in tab[nid].items() if q != su} for nid, su in porta_su.items()}

    # L'host del router e' uno switch anche lui: il suo ponte sulla LAN dice dietro quale scheda sta ogni MAC (tools/nodo.py).
    nid_casa, tab_casa, nic_wan = f"h:{ospite_router['id']}" if ospite_router else "", {}, set()
    if ospite_router and ospite_router.get("fdb"):
        ponti = {(c.get("mac") or "").lower(): c.get("bridge") for g in ospite_router.get("guest") or [] for c in g.get("nic") or []}
        router = next(g for g in ospite_router.get("guest") or [] if any((c.get("mac") or "").lower() == mac_lan for c in g.get("nic") or []))
        tab_casa = {m.lower(): q for m, q in (ospite_router["fdb"].get(ponti[mac_lan]) or {}).items()}
        altri = {c.get("bridge") for c in router.get("nic") or []} - {ponti[mac_lan]}
        nic_wan = {n["nome"].split(".")[0] for n in ospite_router.get("nic") or [] if n.get("bridge") in altri}
        dietro[nid_casa] = tab_casa

    def scheda(nid: str) -> str:
        """La scheda dell'host del router dietro cui sta un nodo: quella dove si vedono piu' apparati che ha dietro."""
        c = Counter(tab_casa[m] for m in dietro.get(nid, {}) if m in tab_casa)
        return c.most_common(1)[0][0] if c else ""

    nome_porta = lambda nid, q: q if nid == nid_casa else f"porta {q}"

    def sotto(mac: str) -> tuple[str, str, bool] | None:
        """(nodo, porta, certo) a cui e' attaccato un MAC. Non certo se su quella porta c'e' un AP che non sa dire se il MAC sta dietro di lui."""
        mac = mac.lower()
        nid = min((k for k, x in dietro.items() if mac in x), key=lambda k: len(dietro[k]), default=None)
        if not nid:
            return None
        dubbio = any(dietro[nid].get((ip_dev.get(v.get("ip")) or {}).get("mac", "").lower()) == dietro[nid][mac] and mac not in tab[k]
                     and (ip_dev.get(v.get("ip")) or {}).get("mac", "").lower() != mac for k, v in tab_ap.items() if k != nid)
        return nid, dietro[nid][mac], not dubbio

    # --- host di virtualizzazione: scatola con dentro i suoi switch virtuali e gli ospiti ---
    ip_host = {h["ip"] for h in hosts if h.get("ip")}
    mac_host = {ip_dev[h["ip"]]["mac"].lower(): h["id"] for h in hosts if h.get("ip") in ip_dev}
    mac_ospiti: set[str] = set()
    spenti = 0
    for h in hosts:
        hid = f"h:{h['id']}"
        nodi[hid] = {"id": hid, "tipo": "host", "nome": h["nome"], "ip": h.get("ip", ""), "online": True}
        for g in h.get("guest") or []:
            if g.get("nome") in aps:   # una VM che e' un access point: si disegna come AP, sotto il suo host
                arco(hid, f"ap:{g['nome']}", "VM", True)
                mac_ospiti.update((nic.get("mac") or "").lower() for nic in g.get("nic") or [])
                continue
            accesa = any((mac_dev.get((c.get("mac") or "").lower()) or {}).get("online") for c in g.get("nic") or [])
            if g.get("stato") != "running" and not accesa:   # l'inventario puo' essere vecchio: se risponde in rete e' accesa
                spenti += 1
                continue
            for i, nic in enumerate(g.get("nic") or [{}]):
                mac = (nic.get("mac") or "").lower()
                if mac in mac_host:   # questa VM e' a sua volta un host: si disegna come host
                    arco(hid, f"h:{mac_host[mac]}", "VM", True)
                    continue
                d = mac_dev.get(mac)
                mac_mostrato = d["mac"] if d else ""
                gid = f"g:{h['id']}:{g.get('id')}:{i}"
                nodi[gid] = {"id": gid, "tipo": "lan", "nome": g.get("nome") or "?", "ip": (d or {}).get("ip") or nic.get("ip") or "",
                             "mac": mac_mostrato, "online": True, "produttore": nic.get("nome", ""), "mac_privato": False,
                             "icona": ICONA_RUOLO.get(rc_di(mac).get("ruolo")) or ("rete" if "opnsense" in (g.get("nome") or "").lower() else
                                      tipo_dispositivo(g.get("nome") or "", "", False) if g.get("tipo") != "lxc" else "server"),
                             "os": rc_di(mac).get("os") or "", "ruolo": rc_di(mac).get("ruolo") or "", "fonti": [], "rete": nic.get("bridge", ""),
                             "ssid": "", "banda": "", "segnale": None, "vlan": int(nic["tag"]) if str(nic.get("tag") or "").isdigit() else None}
                if mac:
                    mac_ospiti.add(mac)
                arco(hid, gid, f"{nic.get('bridge') or '?'} · switch virtuale", True)
        if (h.get("servizi") or {}).get("docker"):
            gid = f"g:{h['id']}:docker"
            nodi[gid] = {"id": gid, "tipo": "lan", "nome": f"{h['servizi']['docker']} container Docker", "ip": "", "mac": "", "online": True,
                         "produttore": "", "mac_privato": False, "icona": "server", "os": "", "ruolo": "", "fonti": [], "rete": "", "ssid": "",
                         "banda": "", "segnale": None}
            arco(hid, gid, "Docker · rete interna", True)
    # cavi dichiarati: l'host con un cavo verso lo switch in linea sta a monte, gli altri stanno sotto il loro switch
    for h in hosts:
        hid, lan_cavi, monte = f"h:{h['id']}", [], h is ospite_router   # chi fa girare il router sta a monte della LAN anche senza uno switch in linea
        if (s := sotto((ip_dev.get(h.get("ip")) or {}).get("mac", ""))) and not h.get("ospitato_da"):   # la misura vale piu' del cavo dichiarato
            arco(s[0], hid, nome_porta(s[0], s[1]), s[2])
            continue
        for c in h.get("cavi") or []:
            if f"sw:{c['switch']}" not in nodi:
                continue
            if c["switch"] in linea:
                verso_casa = ((p.get("tabelle") or {}).get(c["switch"]) or {}).get("sonda")
                arco(f"sw:{c['switch']}", hid, f"porta {verso_casa} · {c['nic']}" if verso_casa else c["nic"], bool(verso_casa))
                monte = True
            else:
                lan_cavi.append(c)
        for c in lan_cavi:
            if monte:
                arco(hid, f"sw:{c['switch']}", f"{c['nic']} ↔ porta {porta_su.get('sw:' + c['switch'], c['porta'])}", True)
            else:
                arco(f"sw:{c['switch']}", hid, f"porta {c['porta']} · {c['nic']}", True)

    casa = nid_casa or None
    mac_di = lambda ip: (ip_dev.get(ip) or {}).get("mac", "").lower()

    # Un AP con piu' cavi puo' stare tra Internet e l'host del router: gli switch di casa lo vedono dalla parte del router, lui vede tutta la casa
    # da una porta sola e ha un altro cavo dietro cui nessuno risponde (la rete di chi da' Internet).
    ap_in_linea = None   # (nodo, porta verso la casa, porta verso Internet)
    for k, v in tab_ap.items() if casa and not linea else ():
        io, viste = mac_di(v.get("ip")), set(tab[k].values())
        fuori = [q for q in v.get("su") or [] if q not in viste]
        if io in tab_casa and nic_wan and tab_casa[io] not in nic_wan:   # l'host lo vede su una scheda che non va verso Internet
            continue
        if len(viste) == 1 and len(fuori) == 1 and any(m in tab[k] for m in col_router if m) and (io in tab_casa or any(
                dietro[sid] for sid in porta_su if sid not in tab_ap and io in tab[sid])) and all(
                tab[sid][io] == porta_su[sid] for sid in porta_su if sid not in tab_ap and io in tab[sid]):
            ap_in_linea = (k, viste.pop() + (f" ↔ {tab_casa[io]}" if io in tab_casa else ""), fuori[0])
            arco(prec, k, f"porta {fuori[0]}", False)
            prec = k
            break

    def genitore(mac: str, ip: str, w: dict | None) -> tuple[str, str, bool] | None:
        """(id del genitore, etichetta, certo) per un dispositivo o un AP; None se non c'e' una misura."""
        if w and f"ap:{w.get('ap')}" in nodi:
            return f"ap:{w['ap']}", w.get("ssid") or "", True
        if s := sotto(mac):
            return s[0], nome_porta(s[0], s[1]), s[2]
        if mac.lower() in fdb_di:
            sid, porta, _ = fdb_di[mac.lower()]
            return sid, f"porta {porta}", True
        r = risultati.get(mac)
        if r and r.get("visto") and r.get("foglia"):
            sw, port = r["foglia"][0]
            if sw in linea:   # uno switch in linea con Internet non ha dispositivi di casa: e' rumore di fondo
                return None
            if casa and str(port) == porta_su.get(f"sw:{sw}"):   # e' la porta verso il router: sta da quella parte, non sotto lo switch
                return casa, "", False
            return f"sw:{sw}", f"porta {port}", True
        if hosts:   # con gli host noti: dietro la porta da cui esce la sonda (dedotto), altrimenti niente linea
            if porta_sonda and porta_sonda[0] in switch and r and r.get("visto") and not r.get("porte"):
                return f"sw:{porta_sonda[0]}", f"porta {porta_sonda[1]}", False
            return None
        if not porte:
            return "opn", "", True
        if r and r.get("visto") and origine:   # nessun'altra porta si e' mossa: sta dal lato della sonda
            return "opn", "", True
        return None

    nascosti = spenti
    for x in disp:
        if x["ip"] in ip_switch:   # uno switch: la sua porta verso l'alto e' l'unica porta nuova nel percorso
            n = ip_switch[x["ip"]]
            if not any(a["a"] == f"sw:{n}" for a in archi):
                pp = (risultati.get(x["mac"]) or {}).get("porte", [])
                su = [(s, q) for s, q in pp if s != n and s not in linea and (s, q) not in origine]
                sue = [q for s, q in pp if s == n]
                if s := sotto(x["mac"]):
                    arco(s[0], f"sw:{n}", nome_porta(s[0], s[1]) + (f" ↔ porta {porta_su[f'sw:{n}']}" if f"sw:{n}" in porta_su else ""), s[2])
                elif len(su) == 1:
                    arco(f"sw:{su[0][0]}", f"sw:{n}", f"porta {su[0][1]}" + (f" ↔ porta {sue[0]}" if sue else ""), True)
            continue
        if x["ip"] in ip_host or x["mac"].lower() in mac_ospiti:
            continue   # e' gia' disegnato come host o come ospite
        if x["ip"] in ip_ap and not x.get("wifi"):
            if not (ap_in_linea and ap_in_linea[0] == f"ap:{ip_ap[x['ip']]}") and (gen := genitore(x["mac"], x["ip"], None)):
                arco(gen[0], f"ap:{ip_ap[x['ip']]}", gen[1], gen[2])
            continue
        if not x["online"]:
            nascosti += 1
            continue
        nid = f"d:{x['mac']}"
        w = x.get("wifi") or {}
        rc = rc_di(x["mac"])
        nodi[nid] = {"id": nid, "tipo": "wifi" if w else "lan", "nome": x["nome"], "ip": x["ip"], "mac": x["mac"],
                     "online": True, "produttore": x.get("produttore") or "", "mac_privato": bool(x.get("mac_privato")),
                     "icona": ICONA_RUOLO.get(rc.get("ruolo")) or tipo_dispositivo(x["nome"], x.get("produttore") or "", bool(w)),
                     "os": rc.get("os") or "", "ruolo": rc.get("ruolo") or "",
                     "fonti": x.get("fonti") or [], "rete": x.get("rete") or "", "ssid": w.get("ssid") or "", "banda": w.get("band") or "",
                     "segnale": w.get("signal")}
        if gen := genitore(x["mac"], x["ip"], x.get("wifi")):
            arco(gen[0], nid, gen[1], gen[2])

    # Il primo switch della casa, se nessuno sa dire dove sta: attaccato all'host che fa girare il router.
    if casa and porta_su and not any(a["a"] == casa for a in archi):   # nessun cavo dichiarato: il router sta oltre lo switch in linea, dalla parte della sonda
        q = ((p.get("tabelle") or {}).get(linea[-1]) or {}).get("sonda") if linea else ap_in_linea[1] if ap_in_linea else None
        arco(prec, casa, f"porta {q}" if q else "", bool(q))
    for nid in porta_su:
        if casa and nid.startswith("sw:") and nid[3:] not in linea and dietro[nid] and not any(a["a"] == nid for a in archi):
            sopra = min((k for k in dietro if set(dietro[nid]) < set(dietro[k])), key=lambda k: len(dietro[k]), default=None)
            sopra = None if sopra == nid_casa else sopra
            q = {dietro[sopra][m] for m in dietro[nid]} if sopra else set()
            if len(q) == 1:
                arco(sopra, nid, f"porta {q.pop()} ↔ porta {porta_su[nid]}", True)
            elif not sopra:
                arco(casa, nid, (f"{scheda(nid)} ↔ " if scheda(nid) else "") + f"porta {porta_su[nid]}", True)
    # Un solo switch senza posto e una sola porta di AP con un cavo e nessun apparato riconosciuto: per esclusione vanno insieme.
    soli = [n for n in switch if n not in linea and not any(a["a"] == f"sw:{n}" and a["certo"] for a in archi)]
    libere = [(k, q) for k, v in tab_ap.items() if k in porta_su for q in v.get("su") or [] if q != porta_su[k] and q not in dietro[k].values()
              and not (ap_in_linea and ap_in_linea[0] == k)]
    if len(soli) == 1:   # gli altri switch devono vedere i due dalla stessa parte
        io = mac_di(switch[soli[0]].get("ip"))
        libere = [(k, q) for k, q in libere if not any(io in t and t.get(mac_di(tab_ap[k].get("ip")), t[io]) != t[io] for t in tab.values())]
    if len(soli) == 1 and len(libere) == 1:
        sid = f"sw:{soli[0]}"
        archi[:] = [a for a in archi if a["a"] != sid]
        arco(libere[0][0], sid, f"porta {libere[0][1]}" + (f" ↔ porta {porta_su[sid]}" if sid in porta_su else ""), False)

    noti = {n.get("ip") for n in nodi.values()} | {x["ip"] for x in disp} | ip_host | set(ip_switch) | set(ip_ap) | set(p.get("assenti") or [])   # assenti: switch configurati che non rispondono piu'
    famiglia = {"switch": "rete", "access point": "rete", "router": "rete", "hypervisor": "server", "nas": "server", "stampante": "stampante",
                "telecamera": "iot", "tv/media": "tv", "telefono": "telefono", "pc": "pc", "server": "server"}
    for ip, h in sh.items():
        mac = (h.get("mac") or "").lower()
        if ip in noti or not (h.get("tipo") or mac) or f"sw:{ip}" in nodi or mac in mac_dev or mac in mac_ospiti:
            continue
        nome = annunciato(h) or ip
        nid = f"d:{mac or ip}"
        nodi[nid] = {"id": nid, "tipo": "lan", "nome": nome, "ip": ip, "mac": mac, "online": True, "produttore": h.get("produttore") or "", "mac_privato": False,
                     "icona": famiglia.get(h.get("tipo"), "altro"), "os": h.get("os") or "", "ruolo": h.get("ruolo") or "", "fonti": ["scoperta"],
                     "rete": "", "ssid": "", "banda": "", "segnale": None}
        if gen := genitore(mac, ip, None) if mac else None:
            arco(gen[0], nid, gen[1], gen[2])
    for sid, n in list(nodi.items()):   # vicini LLDP letti via SNMP: collegano switch a switch
        for l in (sh.get(n.get("ip")) or {}).get("snmp", {}).get("lldp", []) if n["tipo"] == "switch" else []:
            dest = next((d for d, x in nodi.items() if x["tipo"] == "switch" and x["nome"].lower() == (l.get("nome") or "").lower() and d != sid), None)
            if dest and not any(a["a"] == dest for a in archi):
                arco(sid, dest, f"porta {l['porta_locale']} ↔ porta {l.get('porta', '')}", True)

    # VLAN: dal Wi-Fi (la rete ha una VLAN) o dall'indirizzo (sta nella sottorete di una VLAN di OPNsense)
    reti_vlan = []
    for v in vlan or []:
        try:
            reti_vlan.append((v["tag"], ipaddress.ip_interface(v["indirizzo"]).network))
        except ValueError:
            pass
    for n in nodi.values():
        if n["tipo"] not in ("lan", "wifi"):
            continue
        tag = (ssid_vlan or {}).get(n.get("ssid")) or n.get("vlan") or (fdb_di.get((n.get("mac") or "").lower()) or (0, 0, None))[2]
        if not tag and n.get("ip") and not n["id"].startswith("g:"):   # un ospite puo' avere piu' indirizzi (un router): conta solo il tag della sua scheda
            try:
                tag = next((t for t, r in reti_vlan if ipaddress.ip_address(n["ip"]) in r), None)
            except ValueError:
                tag = None
        n["vlan"] = tag
    vl = {n["id"]: n.get("vlan") for n in nodi.values()}
    for a in archi:
        if vl.get(a["a"]):
            a["vlan"] = vl[a["a"]]

    # Piu' apparati con il cavo sulla stessa porta e nessuno switch conosciuto in mezzo: c'e' uno switch non gestito, che nessuno puo' interrogare.
    per_porta_fis: dict[tuple, list] = {}
    for a in archi:
        if a["da"] in porta_su and a["certo"] and a["porta"] and nodi.get(a["a"], {}).get("tipo") != "wifi":
            per_porta_fis.setdefault((a["da"], a["porta"].split(" ")[1]), []).append(a)
    for (da, q), gruppo in per_porta_fis.items():
        if len(gruppo) > 1 and not any(nodi[a["a"]]["tipo"] in ("switch", "ap") for a in gruppo):
            nid = f"u:{da}:{q}"
            nodi[nid] = {"id": nid, "tipo": "switch", "nome": "Switch non gestito", "ip": "", "online": True}
            for a in gruppo:
                a["da"], a["porta"] = nid, ""
            arco(da, nid, f"porta {q}", False)

    # Porte degli switch: quelle usate da un collegamento (dal lato dello switch), quelle con il cavo inserito (dal driver) e quante ne ha.
    for sid, nodo in [(k, x) for k, x in nodi.items() if x["tipo"] == "switch"]:
        v = switch.get(nodo["nome"], {})
        usate = set()
        for a in archi:
            num = re.findall(r"porta (\d+)", a["porta"])
            if num and a["da"] == sid:
                usate.add(int(num[0]))
            if num and a["a"] == sid:
                usate.add(int(num[-1]))
        drv = ((sh.get(nodo.get("ip") or v.get("ip")) or {}).get("driver") or {}).get("dati") or {}
        porte_drv = drv.get("porte") or []
        nodo["usate"] = sorted(usate)
        nodo["su"] = [x["n"] for x in porte_drv if x["su"]]
        nodo["velocita"] = {str(x["n"]): x["velocita"] for x in porte_drv if x["su"] and x["velocita"]}
        nodo["modello"] = (drv.get("info") or {}).get("modello", "")
        nodo["n_porte"] = max([len(porte_drv) or (12 if v.get("unita") == "pacchetti" else 5 if v else 0), *usate])   # shortcut: senza driver, Zyxel XGS1250-12 / Netgear GS105E
        if not nodo["n_porte"]:
            del nodo["n_porte"]
        for x in porte_drv:   # un cavo collegato e nessun apparato riconosciuto (es. sta in una VLAN che la sonda non raggiunge): si mostra e si puo' rinominare
            if x["su"] and x["n"] not in usate and str(x["n"]) != porta_su.get(sid) and sid in porta_su:
                v_porta = x.get("pvid") if x.get("pvid") not in (None, 1) else None
                # chi puo' essere: un solo apparato vero (ne' VM ne' MAC casuale) visto in quella VLAN e senza un posto
                rete_v = next((r for t, r in reti_vlan if t == v_porta), None)
                chi = [y for y in disp if rete_v and y.get("ip") and ipaddress.ip_address(y["ip"]) in rete_v and not y.get("wifi") and not y.get("mac_privato")
                       and y["mac"].lower() not in mac_ospiti and y["mac"].lower() not in mac_host and y["mac"].lower() != mac_lan and y["ip"] not in ip_ap
                       and not any(a["a"] == f"d:{y['mac']}" and a["da"] != nid_casa for a in archi)]   # "dietro la scheda dell'host" e' vago: vale meno della porta
                if len(chi) == 1 and sum(z.get("pvid") == v_porta and z["su"] and z["n"] not in usate for z in porte_drv) == 1:
                    y = chi[0]
                    nid = f"d:{y['mac']}"
                    if nid not in nodi:
                        nascosti -= 1
                    archi[:] = [a for a in archi if a["a"] != nid]
                    nodi[nid] = {"id": nid, "tipo": "lan", "nome": y["nome"], "ip": y["ip"], "mac": y["mac"], "online": bool(y["online"]), "produttore": y.get("produttore") or "",
                                 "mac_privato": False, "icona": ICONA_RUOLO.get(rc_di(y["mac"]).get("ruolo")) or tipo_dispositivo(y["nome"], y.get("produttore") or "", False),
                                 "os": rc_di(y["mac"]).get("os") or "", "ruolo": rc_di(y["mac"]).get("ruolo") or "", "fonti": y.get("fonti") or [], "rete": y.get("rete") or "",
                                 "ssid": "", "banda": "", "segnale": None, "vlan": v_porta}
                    archi.append({"da": sid, "a": nid, "porta": f"porta {x['n']}", "certo": False, "vlan": v_porta})
                    continue
                nid = f"x:{sid[3:]}:{x['n']}"
                nodi[nid] = {"id": nid, "tipo": "lan", "nome": "Apparato sconosciuto", "ip": "", "mac": "", "online": True, "produttore": "", "mac_privato": False,
                             "icona": "altro", "os": "", "ruolo": "", "fonti": [], "rete": "", "ssid": "", "banda": "", "segnale": None, "vlan": v_porta}
                archi.append({"da": sid, "a": nid, "porta": f"porta {x['n']}", "certo": True, **({"vlan": v_porta} if v_porta else {})})

    # Quello che non ha un collegamento misurato non si attacca a caso: resta in una lista a parte.
    con_padre = {a["a"] for a in archi}
    non_collocati = [n["id"] for n in nodi.values() if n["id"] not in con_padre and n["id"] not in ("internet", "opn")]
    return {"nodi": list(nodi.values()), "archi": archi, "vlan": [{"tag": v["tag"], "nome": v.get("nome", "")} for v in vlan or []], "nascosti": nascosti, "non_collocati": non_collocati}
