#!/usr/bin/env python3
"""Ascolta i nomi con cui i dispositivi si annunciano (mDNS e richieste DHCP) e li salva per MAC.

Non cambia nessuna configurazione. Legge i frame dell'interfaccia di rete, quindi su una porta che porta piu' VLAN (per esempio
quella di un host Proxmox) sente i nomi di tutte le VLAN, anche senza un indirizzo li'. Ogni 5 minuti chiede "chi c'e'?" via mDNS
nella rete dell'interfaccia; con --vlan lo chiede anche in ogni VLAN mappata su OPNsense, mettendo l'etichetta al frame. L'elenco
delle VLAN lo scrive owlnest in vlan.json, accanto al file dei nomi (con --invia si legge dalla macchina di owlnest).
Se accanto c'e' anche da_cercare.json (i dispositivi ancora senza nome), li interroga uno per uno con tools/cerca_nomi.py.
Gira come root, sulla macchina di owlnest o su un'altra; in questo caso --invia copia il file via ssh.

Uso: ascolta_annunci.py --file data/annunci.json [--interfaccia eth0 ...] [--invia root@192.0.2.10:/opt/owlnest/data/annunci-nodo1.json]
                        [--vlan] [--secondi 60]
File: {"mac": {"mdns": [nome host], "istanze": [nome del servizio], "dhcp": nome, "upnp"|"netbios"|"inverso"|"certificato": nome, "ip": ip, "visto": secondi}}
"""
import argparse, ctypes, json, re, select, shlex, socket, struct, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cerca_nomi import cerca, upnp   # noqa: E402
from scoperta import dns_domanda, dns_leggi   # noqa: E402

GIORNI = 90          # un nome non piu' sentito da tanto si dimentica
MAX_MAC = 2000       # e l'elenco non cresce senza fine se qualcuno annuncia MAC inventati
ETH_P_ALL = 3
OGNI = 300           # secondi tra una domanda e l'altra
RIPROVA = 6 * 3600   # prima di richiedere il nome allo stesso indirizzo
DOMANDE = ("_services._dns-sd._udp.local", "_workstation._tcp.local", "_companion-link._tcp.local", "_rdlink._tcp.local", "_airplay._tcp.local",
           "_googlecast._tcp.local", "_smb._tcp.local", "_ipp._tcp.local", "_http._tcp.local")


def filtro(porte=(5353, 67)) -> list:
    """BPF: passano solo i pacchetti IPv4 UDP verso queste porte, con o senza etichetta VLAN; il resto non arriva a Python."""
    def ramo(base: int, tipo_a: int) -> list:   # base: inizio dell'intestazione IP
        n = len(porte)
        corpo = [(0x28, 0, 0, tipo_a), (0x15, 0, 4 + n, 0x0800),
                 (0x30, 0, 0, base + 9), (0x15, 0, 2 + n, 17),
                 (0xb1, 0, 0, base), (0x48, 0, 0, base + 2)]
        return corpo + [(0x15, n - i, 0, p) for i, p in enumerate(porte)]
    prima = ramo(14, 12)
    seconda = ramo(18, 16)
    # dopo ogni ramo: scarta (0); il salto "trovato" va all'istruzione dopo lo scarto
    return [(0x28, 0, 0, 12), (0x15, len(prima) + 2, 0, 0x8100),
            *prima, (0x06, 0, 0, 0), (0x06, 0, 0, 65535),
            *seconda, (0x06, 0, 0, 0), (0x06, 0, 0, 65535)]


def apri(interfaccia: str) -> socket.socket:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    istr = b"".join(struct.pack("HBBI", *i) for i in filtro())
    buf = ctypes.create_string_buffer(istr)
    s.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", len(istr) // 8, ctypes.addressof(buf)))   # SO_ATTACH_FILTER
    s.bind((interfaccia, 0))
    s.setsockopt(263, 1, struct.pack("iHH8s", socket.if_nametoindex(interfaccia), 2, 0, b""))   # SOL_PACKET, ADD_MEMBERSHIP, ALLMULTI
    return s


def somma_ip(b: bytes) -> int:
    s = sum(struct.unpack(f">{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


def domanda(mac: bytes, vlan: int, nome: str) -> bytes:
    """Frame con una domanda mDNS. Mittente link-local (169.254.x.y): vale in ogni rete e non occupa un indirizzo di nessuno."""
    dns = dns_domanda(nome)[:-2] + b"\x00\x01"   # risposta in multicast: quella diretta non arriverebbe
    udp = struct.pack(">4H", 5353, 5353, 8 + len(dns), 0) + dns
    mittente = bytes([169, 254, 1 + mac[4] % 254, mac[5]])
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 255, 17, 0, mittente, bytes([224, 0, 0, 251]))
    ip = ip[:10] + struct.pack(">H", somma_ip(ip)) + ip[12:]
    return b"\x01\x00\x5e\x00\x00\xfb" + mac + (struct.pack(">HH", 0x8100, vlan) if vlan else b"") + b"\x08\x00" + ip + udp


def chiedi(s: socket.socket, vlan: list[int]) -> None:
    mac = s.getsockname()[4]
    for v in [0, *vlan]:
        for n in DOMANDE:
            try:
                s.send(domanda(mac, v, n))
            except OSError as e:
                print(f"domanda in VLAN {v} non riuscita: {e}", file=sys.stderr, flush=True)
                break


def leggi_vlan(testo: str) -> list[int]:
    try:
        return [int(v["tag"]) for v in json.loads(testo) if 1 < int(v["tag"]) < 4095]
    except (ValueError, TypeError, KeyError):
        return []


def nomi_mdns(d: bytes, ip: str) -> tuple[set, set]:
    """(nomi host, nomi dei servizi) di una risposta mDNS mandata da ip."""
    if len(d) < 12 or not d[2] & 0x80:   # una domanda non dice come si chiama chi la fa
        return set(), set()
    recs = [(n, t, v) for n, t, v in dns_leggi(d) if n.endswith(".local")]
    host = {n for n, t, v in recs if t == 1 and v == ip}
    if not host and not any(t == 1 for _, t, _ in recs):   # solo IPv6 o solo SRV: il nome host sta li'
        host = {n for n, t, _ in recs if t == 28} or {v[1] for _, t, v in recs if t == 33 and v}
    ist = {v.split("._")[0] for n, t, v in recs if t == 12 and v and "._" in v and not n.startswith("_services.")}
    return {h.removesuffix(".local") for h in host}, ist


def nome_dhcp(d: bytes) -> tuple[str, str]:
    """(mac, nome) di una richiesta DHCP: opzione 12, oppure 81 (FQDN)."""
    if len(d) < 240 or d[0] != 1 or d[2] != 6 or d[236:240] != b"\x63\x82\x53\x63":
        return "", ""
    i, op = 240, {}
    while i + 1 < len(d) and d[i] != 255:
        if d[i] == 0:
            i += 1
            continue
        op[d[i]] = d[i + 2:i + 2 + d[i + 1]]
        i += 2 + d[i + 1]
    nome = op.get(12) or (op.get(81, b"")[3:] if op.get(81, b"\x04")[0] & 4 == 0 else b"")
    return d[28:34].hex(":"), nome.rstrip(b"\x00").decode("utf-8", "replace").split(".")[0]


def leggi_frame(f: bytes) -> dict | None:
    """{"mac", "ip", "mdns", "istanze", "dhcp"} se il frame dice un nome, altrimenti None."""
    o = 18 if f[12:14] == b"\x81\x00" else 14
    if len(f) < o + 28 or f[o - 2:o] != b"\x08\x00" or f[o + 9] != 17 or struct.unpack(">H", f[o + 6:o + 8])[0] & 0x1FFF:
        return None
    u = o + (f[o] & 15) * 4
    ip, porta, dati = ".".join(map(str, f[o + 12:o + 16])), struct.unpack(">H", f[u + 2:u + 4])[0], f[u + 8:]
    try:
        if porta == 5353:
            host, ist = nomi_mdns(dati, ip)
            return {"mac": f[6:12].hex(":"), "ip": ip, "mdns": host, "istanze": ist, "dhcp": ""} if host or ist else None
        mac, nome = nome_dhcp(dati)
        return {"mac": mac, "ip": "", "mdns": set(), "istanze": set(), "dhcp": nome} if mac and nome else None
    except (struct.error, IndexError, RecursionError):
        return None


def aggiungi(tutti: dict, a: dict, adesso: float) -> bool:
    """Mette un annuncio nell'elenco; True se va salvato. Un nome host nuovo va davanti ai precedenti, che restano:
    un apparato puo' annunciarne piu' di uno a turno, e owlnest prende il primo leggibile."""
    v = tutti.setdefault(a["mac"], {"mdns": [], "istanze": [], "dhcp": "", "ip": "", "visto": 0})
    prima = json.dumps({k: v[k] for k in ("mdns", "istanze", "dhcp", "ip")})
    v["mdns"] = [*sorted(a["mdns"] - set(v["mdns"])), *v["mdns"]][:5]
    v["istanze"] = sorted(set(v["istanze"]) | a["istanze"])[:20]
    v["dhcp"], v["ip"] = a["dhcp"] or v["dhcp"], a["ip"] or v["ip"]
    nuovo = json.dumps({k: v[k] for k in ("mdns", "istanze", "dhcp", "ip")}) != prima or adesso - v["visto"] > 3600
    if nuovo:
        v["visto"] = int(adesso)
    return nuovo


def interroga(p: Path, tutti: dict, provati: dict, adesso: float) -> bool:
    """Chiede il nome ai dispositivi elencati in da_cercare.json; al massimo 32 per volta. True se ha trovato qualcosa."""
    try:
        mancanti = {v["ip"]: v["mac"] for v in json.loads(p.with_name("da_cercare.json").read_text())}
    except (OSError, ValueError, TypeError, KeyError):
        return False
    ora = [ip for ip, mac in mancanti.items() if adesso - provati.get((ip, mac), 0) > RIPROVA][:32]
    provati.update({(ip, mancanti[ip]): adesso for ip in ora})
    trovati = {mancanti[ip]: {**v, "ip": ip} for ip, v in cerca(ora).items()} if ora else {}
    if adesso - provati.get("upnp", 0) > RIPROVA / 6:
        provati["upnp"] = adesso
        for mac, nome in upnp().items():
            trovati.setdefault(mac, {})["upnp"] = nome
    for mac, v in trovati.items():
        tutti.setdefault(mac, {"mdns": [], "istanze": [], "dhcp": "", "ip": "", "visto": 0}).update(v, visto=int(adesso))
    return bool(trovati)


def pulisci(tutti: dict, adesso: float) -> dict:
    vivi = sorted(((m, v) for m, v in tutti.items() if adesso - v["visto"] < GIORNI * 86400), key=lambda x: -x[1]["visto"])
    return dict(vivi[:MAX_MAC])


def salva(p: Path, tutti: dict, invia: str) -> str | None:
    """Il contenuto di vlan.json ("" se non c'e'), None se l'invio non e' riuscito."""
    testo = json.dumps(tutti, ensure_ascii=False)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(testo)
    tmp.replace(p)
    if not invia:
        v = p.with_name("vlan.json")
        return v.read_text() if v.exists() else ""
    chi, dove = invia.split(":", 1)
    d, v = shlex.quote(dove), shlex.quote(str(Path(dove).with_name("vlan.json")))
    try:
        r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", chi, f"cat > {d}.tmp && mv {d}.tmp {d} && {{ cat {v} 2>/dev/null || true; }}"],
                           input=testo, text=True, capture_output=True, timeout=20)
    except subprocess.TimeoutExpired:
        r = None
    if not r or r.returncode:
        print(f"invio non riuscito: {r.stderr.strip() if r else 'tempo scaduto'}", file=sys.stderr, flush=True)
        return None
    return r.stdout


def predefinita() -> str:
    r = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True).stdout
    return re.search(r"\bdev (\S+)", r).group(1)


def main() -> None:
    a = argparse.ArgumentParser()
    a.add_argument("--file", required=True)
    a.add_argument("--interfaccia", action="append")
    a.add_argument("--invia", default="")
    a.add_argument("--vlan", action="store_true", help="chiede anche nelle VLAN mappate: l'interfaccia deve portarle etichettate")
    a.add_argument("--secondi", type=float, default=0, help="si ferma dopo questo tempo (0 = mai)")
    o = a.parse_args()
    p = Path(o.file)
    try:
        tutti = json.loads(p.read_text())
    except (OSError, ValueError):
        tutti = {}
    socks = [apri(i) for i in o.interfaccia or [predefinita()]]
    inizio, ultimo, da_salvare, chiesto, vlan, provati = time.time(), 0.0, True, 0.0, [], {}   # il primo salvataggio legge anche l'elenco delle VLAN
    while not o.secondi or time.time() - inizio < o.secondi:
        if ultimo and time.time() - chiesto > OGNI:
            chiesto, da_salvare = time.time(), True
            for s in socks:
                chiedi(s, vlan if o.vlan else [])
            try:
                interroga(p, tutti, provati, time.time())
            except Exception as e:   # noqa: BLE001 - una risposta strana non deve fermare l'ascolto
                print(f"ricerca dei nomi: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        for s in select.select(socks, [], [], 5)[0]:
            if x := leggi_frame(s.recv(65535)):
                da_salvare |= aggiungi(tutti, x, time.time())
        if da_salvare and time.time() - ultimo > 15:   # al massimo un salvataggio ogni 15 s
            tutti = pulisci(tutti, time.time())
            risposta = salva(p, tutti, o.invia)
            da_salvare, ultimo = risposta is None, time.time()
            vlan = vlan if risposta is None else leggi_vlan(risposta)
    if da_salvare:
        salva(p, pulisci(tutti, time.time()), o.invia)


if __name__ == "__main__":
    main()
