"""Mappa della rete: nodi e collegamenti per disegnarla. Funzione pura, senza rete.

Ricava la struttura da quello che owlnest sa gia': dispositivi, access point, e (se fatta)
la ricerca delle porte degli switch. Un collegamento "certo" e' misurato (porta degli switch, AP a cui
e' associato un client Wi-Fi); l'unico dedotto e' lo switch in linea con Internet. Cio' che non ha una misura va in "non_collocati".
"""


import ipaddress
import re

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


def costruisci(disp: list[dict], aps: dict[str, dict], porte: dict | None, opn: str = "OPNsense", lan: str = "", riconosciuti: dict | None = None) -> dict:
    """aps: {nome: {"ip": str, "online": bool}}; porte: contenuto di porte.json oppure None."""
    nodi = {"internet": {"id": "internet", "tipo": "internet", "nome": "Internet", "online": True},
            "opn": {"id": "opn", "tipo": "router", "nome": opn, "online": True}}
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
    ip_switch = {v.get("ip"): n for n, v in switch.items() if v.get("ip")}
    ip_ap = {a.get("ip"): n for n, a in aps.items() if a.get("ip")}

    for n in switch:
        nodi[f"sw:{n}"] = {"id": f"sw:{n}", "tipo": "switch", "nome": n, "online": True}
    for n, a in aps.items():
        nodi[f"ap:{n}"] = {"id": f"ap:{n}", "tipo": "ap", "nome": n, "ip": a.get("ip", ""), "online": bool(a.get("online"))}

    linea = sorted(n for n in in_linea if n in switch)
    prec = "internet"
    for n in linea:   # Internet -> switch in linea -> router
        arco(prec, f"sw:{n}", "", False)
        prec = f"sw:{n}"
    arco(prec, "opn", "", not linea)
    for n in switch:
        if n in linea:
            continue
        porte_su = [f"porta {o[1]}" for o in origine if o[0] == n]
        if porte_su:   # senza una misura lo switch resta tra i "non collocati": niente linea inventata
            arco("opn", f"sw:{n}", " · ".join(porte_su), True)

    def genitore(mac: str, ip: str, w: dict | None) -> tuple[str, str, bool] | None:
        """(id del genitore, etichetta, certo) per un dispositivo o un AP; None se non c'e' una misura."""
        if w and f"ap:{w.get('ap')}" in nodi:
            return f"ap:{w['ap']}", w.get("ssid") or "", True
        r = risultati.get(mac)
        if r and r.get("visto") and r.get("foglia"):
            sw, port = r["foglia"][0]
            if sw in linea:   # uno switch in linea con Internet non ha dispositivi di casa: e' rumore di fondo
                return None
            return f"sw:{sw}", f"porta {port}", True
        if not porte:
            return "opn", "", True
        if r and r.get("visto") and origine:   # nessun'altra porta si e' mossa: sta dal lato della sonda
            return "opn", "", True
        return None

    nascosti = 0
    for x in disp:
        if x["ip"] in ip_switch or x["ip"] in ip_ap and not x.get("wifi"):
            # E' uno switch o un AP: rinominato e collegato come tale.
            if x["ip"] in ip_ap and (gen := genitore(x["mac"], x["ip"], None)):
                arco(gen[0], f"ap:{ip_ap[x['ip']]}", gen[1], gen[2])
            continue
        if not x["online"]:
            nascosti += 1
            continue
        nid = f"d:{x['mac']}"
        w = x.get("wifi") or {}
        rc = ((riconosciuti or {}).get("dispositivi") or {}).get(x["mac"]) or {}
        nodi[nid] = {"id": nid, "tipo": "wifi" if w else "lan", "nome": x["nome"], "ip": x["ip"], "mac": x["mac"],
                     "online": True, "produttore": x.get("produttore") or "", "mac_privato": bool(x.get("mac_privato")),
                     "icona": ICONA_RUOLO.get(rc.get("ruolo")) or tipo_dispositivo(x["nome"], x.get("produttore") or "", bool(w)),
                     "os": rc.get("os") or "", "ruolo": rc.get("ruolo") or "",
                     "fonti": x.get("fonti") or [], "rete": x.get("rete") or "", "ssid": w.get("ssid") or "", "banda": w.get("band") or "",
                     "segnale": w.get("signal")}
        if gen := genitore(x["mac"], x["ip"], x.get("wifi")):
            arco(gen[0], nid, gen[1], gen[2])

    # Quello che non ha un collegamento misurato non si attacca a caso: resta in una lista a parte.
    con_padre = {a["a"] for a in archi}
    non_collocati = [n["id"] for n in nodi.values() if n["id"] not in con_padre and n["id"] not in ("internet", "opn")]
    return {"nodi": list(nodi.values()), "archi": archi, "nascosti": nascosti, "non_collocati": non_collocati}
