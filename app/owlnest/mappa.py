"""Mappa della rete: nodi e collegamenti per disegnarla. Funzione pura, senza rete.

Ricava la struttura da quello che owlnest sa gia': dispositivi, access point, e (se fatta)
la ricerca delle porte degli switch. Un collegamento "certo" e' misurato (porta degli switch, AP a cui
e' associato un client Wi-Fi); l'unico dedotto e' lo switch in linea con Internet. Cio' che non ha una misura va in "non_collocati".
"""


import ipaddress
import re
from collections import Counter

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
               vlan: list[dict] | None = None, ssid_vlan: dict | None = None, scoperta: dict | None = None) -> dict:
    """aps: {nome: {"ip": str, "online": bool}}; porte: contenuto di porte.json; inventario: inventario.json (host e ospiti)."""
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
    for n in linea:   # Internet -> switch in linea
        arco(prec, f"sw:{n}", "", False)
        prec = f"sw:{n}"
    if not hosts:
        arco(prec, "opn", "", not linea)
        for n in switch:
            if n in linea:
                continue
            porte_su = [f"porta {o[1]}" for o in origine if o[0] == n]
            if porte_su:   # senza una misura lo switch resta tra i "non collocati": niente linea inventata
                arco("opn", f"sw:{n}", " · ".join(porte_su), True)

    mac_dev = {x["mac"].lower(): x for x in disp}
    ip_dev = {x["ip"]: x for x in disp if x.get("ip")}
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

    # --- access point che fanno anche da switch: la sonda dice su quale loro porta sta ogni MAC ---
    mac_lan = (ip_dev.get(lan.split("/")[0]) or {}).get("mac", "").lower() if lan else ""
    dietro: dict[str, dict[str, str]] = {}   # {AP: {mac: porta}} solo per chi sta oltre l'AP, cioe' non dalla parte del router
    porta_su: dict[str, str] = {}            # {AP: porta verso il router}
    for n, v in (p.get("ap") or {}).items():
        pp = {m.lower(): q for m, q in (v.get("porte") or {}).items()}
        su = pp.get(mac_lan)
        io = risultati.get((ip_dev.get(v.get("ip")) or {}).get("mac"), {})
        if not su and io.get("visto") and not io.get("porte"):
            # il router non ha risposto: l'AP sta dal lato della sonda, quindi chi passa dagli switch sta tutto dall'altra parte
            oltre = Counter(q for m, q in pp.items() if (risultati.get(m) or {}).get("porte"))
            su = next((q for q, c in oltre.most_common(1) if c >= 2 and c > 0.6 * sum(oltre.values())), None)
        if n in aps and su:
            porta_su[n] = su
            dietro[n] = {m: q for m, q in pp.items() if q != su}

    def sotto_ap(mac: str) -> tuple[str, str] | None:
        """(AP, porta) a cui e' attaccato un MAC; con piu' AP in fila vale l'ultimo, quello con meno apparati dietro."""
        chi = [n for n, x in dietro.items() if mac.lower() in x]
        n = min(chi, key=lambda k: len(dietro[k]), default=None)
        return (n, dietro[n][mac.lower()]) if n else None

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
            if g.get("stato") != "running":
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
        hid, lan_cavi, monte = f"h:{h['id']}", [], False
        if (s := sotto_ap((ip_dev.get(h.get("ip")) or {}).get("mac", ""))) and not h.get("ospitato_da"):   # la misura vale piu' del cavo dichiarato
            arco(f"ap:{s[0]}", hid, f"porta {s[1]}", True)
            continue
        for c in h.get("cavi") or []:
            if f"sw:{c['switch']}" not in nodi:
                continue
            if c["switch"] in linea:
                arco(f"sw:{c['switch']}", hid, c["nic"], False)
                monte = True
            else:
                lan_cavi.append(c)
        for c in lan_cavi:
            if monte:
                arco(hid, f"sw:{c['switch']}", f"{c['nic']} ↔ porta {c['porta']}", True)
            else:
                arco(f"sw:{c['switch']}", hid, f"porta {c['porta']} · {c['nic']}", True)

    def genitore(mac: str, ip: str, w: dict | None) -> tuple[str, str, bool] | None:
        """(id del genitore, etichetta, certo) per un dispositivo o un AP; None se non c'e' una misura."""
        if w and f"ap:{w.get('ap')}" in nodi:
            return f"ap:{w['ap']}", w.get("ssid") or "", True
        if s := sotto_ap(mac):
            return f"ap:{s[0]}", f"porta {s[1]}", True
        if mac.lower() in fdb_di:
            sid, porta, _ = fdb_di[mac.lower()]
            return sid, f"porta {porta}", True
        r = risultati.get(mac)
        if r and r.get("visto") and r.get("foglia"):
            sw, port = r["foglia"][0]
            if sw in linea:   # uno switch in linea con Internet non ha dispositivi di casa: e' rumore di fondo
                return None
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
                if s := sotto_ap(x["mac"]):
                    arco(f"ap:{s[0]}", f"sw:{n}", f"porta {s[1]}" + (f" ↔ porta {sue[0]}" if len(sue) == 1 else ""), True)
                elif len(su) == 1:
                    arco(f"sw:{su[0][0]}", f"sw:{n}", f"porta {su[0][1]}" + (f" ↔ porta {sue[0]}" if sue else ""), True)
            continue
        if x["ip"] in ip_host or x["mac"].lower() in mac_ospiti:
            continue   # e' gia' disegnato come host o come ospite
        if x["ip"] in ip_ap and not x.get("wifi"):
            if gen := genitore(x["mac"], x["ip"], None):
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

    # Un solo switch senza posto e una sola porta di AP con un cavo e nessun apparato riconosciuto: per esclusione vanno insieme.
    soli = [n for n in switch if n not in linea and not any(a["a"] == f"sw:{n}" for a in archi)]
    libere = [(n, q) for n, su in porta_su.items() for q in p["ap"][n].get("su") or [] if q != su and q not in dietro[n].values()]
    if len(soli) == 1 and len(libere) == 1:
        arco(f"ap:{libere[0][0]}", f"sw:{soli[0]}", f"porta {libere[0][1]}", False)

    noti = {n.get("ip") for n in nodi.values()} | {x["ip"] for x in disp} | ip_host | set(ip_switch) | set(ip_ap)
    famiglia = {"switch": "rete", "access point": "rete", "router": "rete", "hypervisor": "server", "nas": "server", "stampante": "stampante",
                "telecamera": "iot", "tv/media": "tv", "telefono": "telefono", "pc": "pc", "server": "server"}
    for ip, h in sh.items():
        mac = (h.get("mac") or "").lower()
        if ip in noti or not (h.get("tipo") or mac) or f"sw:{ip}" in nodi or mac in mac_dev or mac in mac_ospiti:
            continue
        nome = next(iter((h.get("mdns") or {}).get("nomi") or []), "") or (h.get("ssdp") or {}).get("friendlyName") or ip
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

    # Quello che non ha un collegamento misurato non si attacca a caso: resta in una lista a parte.
    con_padre = {a["a"] for a in archi}
    non_collocati = [n["id"] for n in nodi.values() if n["id"] not in con_padre and n["id"] not in ("internet", "opn")]
    return {"nodi": list(nodi.values()), "archi": archi, "vlan": [{"tag": v["tag"], "nome": v.get("nome", "")} for v in vlan or []], "nascosti": nascosti, "non_collocati": non_collocati}
