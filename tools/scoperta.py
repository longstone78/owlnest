#!/usr/bin/env python3
"""Scoperta della rete: trova tutto quello che riesce, con tutti i metodi che ha, anche se ci mette ore.

Solo libreria standard di Python (+ nmap, se c'e', per velocita' e per il sistema operativo). Va lanciata come root
su una macchina con accesso alla rete (serve per ARP, per ascoltare LLDP/CDP e per nmap -O). Funziona su qualunque rete:
parte dalle interfacce della macchina e, se la rete e' grande, la scorre a blocchi di /24 riprendendo da dove era arrivata.

Fasi (ognuna salva quello che trova prima di passare alla successiva):
  reti      sottoreti delle interfacce (+ quelle indicate nella richiesta)
  host      chi risponde: ARP/ICMP/TCP con nmap -sn, altrimenti ping + tabella ARP
  ascolto   mDNS, SSDP/UPnP, LLDP e CDP (annunci dei dispositivi, vicini degli switch)
  servizi   porte aperte, versioni, sistema operativo (nmap) e intestazioni/titolo delle pagine web
  snmp      sysDescr, interfacce, VLAN, tabella MAC (FDB) e vicini LLDP degli switch/router che rispondono
  percorsi  traceroute: dove stanno i router tra una rete e l'altra
  accessi   per i dispositivi con credenziali salvate dall'utente: SNMP e SSH (tabella MAC, VLAN, vicini)
Poi classifica ogni dispositivo e prepara l'elenco "da analizzare": apparati di rete che sembrano gestibili e
per i quali non si e' ancora capito nulla. owlnest chiede all'utente utente e password e rilancia la fase accessi.

File in DATA (cartella dell'app + /data, oppure --dati):
  scoperta_richiesta.json  <- {"reti": [...], "vlan": [reti delle VLAN, in piu' di quelle locali], "ascolto": 45, "max_minuti": 180, "solo": [ip], "gestiti": [ip]}
  credenziali.json         <- [{"id","ip" (o "*"),"tipo":"snmp"|"ssh","utente","password","community"}]
  scoperta_stato.json      -> avanzamento
  scoperta.json            -> risultato
Uso: scoperta.py [cartella_app]
"""
import ipaddress, json, os, re, select, socket, struct, subprocess, sys, tempfile, threading, time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import drivers   # noqa: E402  (driver degli apparati: tools/drivers)
from sonda_porte import PORTE_NMAP, leggi_nmap   # noqa: E402  (stessa lettura di nmap della sonda delle porte)

APP = Path(sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else "/opt/owlnest")
DATA = APP / "data"
COMMUNITY = ["public", "private"]
MAC_RX = re.compile(r"(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b|\b[0-9a-f]{6}-[0-9a-f]{6}\b")


def scrivi(nome: str, obj) -> None:
    tmp = DATA / (nome + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False))
    tmp.replace(DATA / nome)


def mac_norm(s: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", s).lower()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 else ""


# ======================= SNMP v2c minimo (BER a mano) =======================
def _len(n: int) -> bytes:
    return bytes([n]) if n < 128 else (b"\x81" + bytes([n]) if n < 256 else b"\x82" + struct.pack(">H", n))


def _tlv(t: int, v: bytes) -> bytes:
    return bytes([t]) + _len(len(v)) + v


def _int(n: int) -> bytes:
    return _tlv(2, n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True))


def _oid(s: str) -> bytes:
    p = [int(x) for x in s.strip(".").split(".")]
    b = bytes([40 * p[0] + p[1]])
    for x in p[2:]:
        c = [x & 0x7F]
        x >>= 7
        while x:
            c.append((x & 0x7F) | 0x80)
            x >>= 7
        b += bytes(reversed(c))
    return _tlv(6, b)


def _leggi(d: bytes, i: int):
    """(tag, valore, posizione dopo)"""
    t, n = d[i], d[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(d[i:i + k], "big")
        i += k
    return t, d[i:i + n], i + n


def _figli(d: bytes) -> list:
    out, i = [], 0
    while i < len(d):
        t, v, i = _leggi(d, i)
        out.append((t, v))
    return out


def _oid_str(v: bytes) -> str:
    p, x = [v[0] // 40, v[0] % 40], 0
    for b in v[1:]:
        x = (x << 7) | (b & 0x7F)
        if not b & 0x80:
            p.append(x)
            x = 0
    return ".".join(map(str, p))


def _valore(t: int, v: bytes):
    if t == 2:
        return int.from_bytes(v, "big", signed=True)
    if t in (0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(v, "big")
    if t == 4:
        return v
    if t == 6:
        return _oid_str(v)
    if t == 0x40 and len(v) == 4:
        return ".".join(map(str, v))
    return None   # NULL, noSuchObject, noSuchInstance, endOfMibView


def snmp_richiesta(rid: int, comunita: str, oid: str, tipo: int = 0xA5, ripetizioni: int = 20) -> bytes:
    """tipo 0xA0 = GET, 0xA5 = GETBULK."""
    vb = _tlv(0x30, _tlv(0x30, _oid(oid) + b"\x05\x00"))
    corpo = _int(rid) + (_int(0) + _int(ripetizioni) if tipo == 0xA5 else _int(0) + _int(0)) + vb
    return _tlv(0x30, _int(1) + _tlv(4, comunita.encode()) + _tlv(tipo, corpo))


def snmp_risposta(d: bytes, rid: int) -> list | None:
    """[(oid, valore, fine_mib)] oppure None se non e' la risposta attesa."""
    try:
        _, corpo, _ = _leggi(d, 0)
        f = _figli(corpo)
        t, pdu = f[2]
        if t != 0xA2:
            return None
        g = _figli(pdu)
        if int.from_bytes(g[0][1], "big", signed=True) != rid or int.from_bytes(g[1][1], "big") != 0:
            return None
        out = []
        for _, vb in _figli(g[3][1]):
            o, v = _figli(vb)
            out.append((_oid_str(o[1]), _valore(v[0], v[1]), v[0] == 0x82))
        return out
    except (IndexError, ValueError):
        return None


def snmp_chiedi(ip: str, comunita: str, oid: str, tipo: int = 0xA5, timeout: float = 1.5, tentativi: int = 2, ripetizioni: int = 20, porta: int = 161) -> list | None:
    rid = int.from_bytes(os.urandom(3), "big")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        for _ in range(tentativi):
            s.sendto(snmp_richiesta(rid, comunita, oid, tipo, ripetizioni), (ip, porta))
            try:
                r = snmp_risposta(s.recvfrom(65535)[0], rid)
            except socket.timeout:
                continue
            except OSError:
                return None
            if r is not None:
                return r
    finally:
        s.close()
    return None


def snmp_walk(ip: str, comunita: str, base: str, massimo: int = 6000, porta: int = 161) -> list:
    out, corrente = [], base
    while len(out) < massimo:
        r = snmp_chiedi(ip, comunita, corrente, porta=porta)
        if not r:
            break
        fine = False
        for oid, v, eom in r:
            if eom or not oid.startswith(base + "."):
                fine = True
                break
            out.append((oid, v))
            corrente = oid
        if fine:
            break
    return out


def _testo(v) -> str:
    return v.decode("utf-8", "replace").strip("\x00 ") if isinstance(v, bytes) else ("" if v is None else str(v))


def _indice(oid: str, base: str) -> list:
    return [int(x) for x in oid[len(base) + 1:].split(".")]


def snmp_dispositivo(ip: str, comunita: str, porta: int = 161) -> dict | None:
    """Tutto quello che si puo' sapere da SNMP: identita', porte, VLAN, tabella MAC, vicini LLDP. None se non risponde."""
    g = snmp_chiedi(ip, comunita, "1.3.6.1.2.1.1", 0xA5, ripetizioni=8, porta=porta)
    if not g:
        return None
    sist = {o: v for o, v, _ in g}
    d = {"comunita": comunita, "descr": _testo(sist.get("1.3.6.1.2.1.1.1.0")), "nome": _testo(sist.get("1.3.6.1.2.1.1.5.0")),
         "oid": str(sist.get("1.3.6.1.2.1.1.2.0") or "")}
    nomi = {_indice(o, "1.3.6.1.2.1.31.1.1.1.1")[0]: _testo(v) for o, v in snmp_walk(ip, comunita, "1.3.6.1.2.1.31.1.1.1.1", porta=porta)}
    if not nomi:
        nomi = {_indice(o, "1.3.6.1.2.1.2.2.1.2")[0]: _testo(v) for o, v in snmp_walk(ip, comunita, "1.3.6.1.2.1.2.2.1.2", porta=porta)}
    d["interfacce"] = {str(k): v for k, v in nomi.items()}
    porta_if = {_indice(o, "1.3.6.1.2.1.17.1.4.1.2")[0]: v for o, v in snmp_walk(ip, comunita, "1.3.6.1.2.1.17.1.4.1.2", porta=porta)}
    nome_porta = lambda p: nomi.get(porta_if.get(p, p), str(p))
    fdb = []
    for o, v in snmp_walk(ip, comunita, "1.3.6.1.2.1.17.7.1.2.2.1.2", porta=porta):   # Q-BRIDGE: vlan.mac
        ix = _indice(o, "1.3.6.1.2.1.17.7.1.2.2.1.2")
        if len(ix) == 7 and isinstance(v, int) and v:
            fdb.append({"mac": ":".join(f"{b:02x}" for b in ix[1:]), "porta": nome_porta(v), "vlan": ix[0]})
    if not fdb:
        for o, v in snmp_walk(ip, comunita, "1.3.6.1.2.1.17.4.3.1.2", porta=porta):   # BRIDGE: mac
            ix = _indice(o, "1.3.6.1.2.1.17.4.3.1.2")
            if len(ix) == 6 and isinstance(v, int) and v:
                fdb.append({"mac": ":".join(f"{b:02x}" for b in ix), "porta": nome_porta(v), "vlan": None})
    d["fdb"] = fdb
    d["vlan"] = [{"id": _indice(o, "1.3.6.1.2.1.17.7.1.4.3.1.1")[0], "nome": _testo(v)} for o, v in snmp_walk(ip, comunita, "1.3.6.1.2.1.17.7.1.4.3.1.1", porta=porta)]
    pvid = {_indice(o, "1.3.6.1.2.1.17.7.1.4.5.1.1")[0]: v for o, v in snmp_walk(ip, comunita, "1.3.6.1.2.1.17.7.1.4.5.1.1", porta=porta)}
    d["pvid"] = {nome_porta(p): v for p, v in pvid.items()}
    lldp: dict = {}
    for campo, base in (("chassis", "1.0.8802.1.1.2.1.4.1.1.5"), ("porta", "1.0.8802.1.1.2.1.4.1.1.7"), ("nome", "1.0.8802.1.1.2.1.4.1.1.9")):
        for o, v in snmp_walk(ip, comunita, base, porta=porta):
            ix = _indice(o, base)   # timeMark, localPort, remIndex
            lldp.setdefault((ix[1], ix[2]), {})[campo] = mac_norm(v.hex()) if (campo == "chassis" and isinstance(v, bytes) and len(v) == 6) else _testo(v)
    d["lldp"] = [{"porta_locale": nome_porta(lp), **r} for (lp, _), r in sorted(lldp.items())]
    return d


# ======================= LLDP / CDP =======================
def lldp_leggi(frame: bytes) -> dict | None:
    if len(frame) < 16 or frame[12:14] != b"\x88\xcc":
        return None
    r, i = {"da": ":".join(f"{b:02x}" for b in frame[6:12]), "protocollo": "lldp"}, 14
    while i + 2 <= len(frame):
        h = struct.unpack(">H", frame[i:i + 2])[0]
        t, n = h >> 9, h & 0x1FF
        v, i = frame[i + 2:i + 2 + n], i + 2 + n
        if t == 0:
            break
        if t in (1, 2) and v:
            sub, val = v[0], v[1:]
            r["chassis" if t == 1 else "porta"] = mac_norm(val.hex()) if (sub in (3, 4) and len(val) == 6) else val.decode("utf-8", "replace")
        elif t == 4:
            r["descrizione_porta"] = v.decode("utf-8", "replace")
        elif t == 5:
            r["nome"] = v.decode("utf-8", "replace")
        elif t == 6:
            r["descr"] = v.decode("utf-8", "replace")
        elif t == 8 and len(v) >= 6 and v[1] == 1 and v[0] >= 5:
            r["ip"] = ".".join(map(str, v[2:6]))
    return r if "chassis" in r else None


def cdp_leggi(frame: bytes) -> dict | None:
    if len(frame) < 30 or frame[:6] != bytes.fromhex("01000ccccccc") or frame[14:22] != bytes.fromhex("aaaa0300000c2000"):
        return None
    r, i = {"da": ":".join(f"{b:02x}" for b in frame[6:12]), "protocollo": "cdp"}, 26
    while i + 4 <= len(frame):
        t, n = struct.unpack(">HH", frame[i:i + 4])
        if n < 4:
            break
        v, i = frame[i + 4:i + n], i + n
        if t == 1:
            r["nome"] = v.decode("utf-8", "replace")
        elif t == 3:
            r["porta"] = v.decode("utf-8", "replace")
        elif t == 6:
            r["descr"] = v.decode("utf-8", "replace")
    return r if "nome" in r else None


def ascolta_lldp(secondi: float) -> list:
    """LLDP/CDP: gli switch si annunciano ogni 30-60 s, quindi serve restare in ascolto abbastanza a lungo."""
    out = {}
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    except (AttributeError, OSError):
        return []
    fine = time.time() + secondi
    while (resto := fine - time.time()) > 0:
        if not select.select([s], [], [], min(resto, 1))[0]:
            continue
        f = s.recv(2048)
        r = lldp_leggi(f) or cdp_leggi(f)
        if r:
            out[(r["da"], r.get("porta"))] = r
    s.close()
    return list(out.values())


# ======================= mDNS / SSDP =======================
def dns_nome(d: bytes, i: int) -> tuple[str, int]:
    parti, fine, salti = [], None, 0
    while i < len(d) and salti < 20:
        n = d[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 == 0xC0:
            fine = fine or i + 2
            i = ((n & 0x3F) << 8) | d[i + 1]
            salti += 1
            continue
        parti.append(d[i + 1:i + 1 + n].decode("utf-8", "replace"))
        i += 1 + n
    return ".".join(parti), (fine or i)


def dns_leggi(d: bytes) -> list:
    """[(nome, tipo, dati)] di tutte le sezioni; dati: nome (PTR), ip (A), (porta, host) (SRV), testo (TXT)."""
    if len(d) < 12:
        return []
    qd, an, ns, ar = struct.unpack(">4H", d[4:12])
    i, out = 12, []
    for _ in range(qd):
        _, i = dns_nome(d, i)
        i += 4
    for _ in range(an + ns + ar):
        if i >= len(d):
            break
        nome, i = dns_nome(d, i)
        t, _, _, n = struct.unpack(">HHIH", d[i:i + 10])
        i += 10
        v = d[i:i + n]
        if t == 12:
            dati = dns_nome(d, i)[0]
        elif t == 1 and n == 4:
            dati = ".".join(map(str, v))
        elif t == 33 and n >= 7:
            dati = (struct.unpack(">H", v[4:6])[0], dns_nome(d, i + 6)[0])
        elif t == 16:
            dati, j = [], 0
            while j < len(v):
                dati.append(v[j + 1:j + 1 + v[j]].decode("utf-8", "replace"))
                j += 1 + v[j]
        else:
            dati = None
        out.append((nome, t, dati))
        i += n
    return out


def dns_domanda(nome: str) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in nome.strip(".").split(".")) + b"\x00"
    return struct.pack(">6H", 0, 0, 1, 0, 0, 0) + q + struct.pack(">HH", 12, 0x8001)


def ascolta_mdns(secondi: float) -> dict:
    """{ip: {"host": [nome host], "nomi": [host e servizi], "servizi": [...]}} da mDNS (DNS-SD): chiede l'elenco dei servizi e poi ogni tipo trovato."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind(("", 5353))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.251") + socket.inet_aton("0.0.0.0"))
    except OSError:
        s.bind(("", 0))
    s.settimeout(0.5)
    host: dict = {}
    tipi, chiesti, fine = set(), set(), time.time() + secondi
    s.sendto(dns_domanda("_services._dns-sd._udp.local"), ("224.0.0.251", 5353))
    ultimo = time.time()
    while time.time() < fine:
        if time.time() - ultimo > 3:
            for t in tipi - chiesti:
                s.sendto(dns_domanda(t), ("224.0.0.251", 5353))
                chiesti.add(t)
            ultimo = time.time()
        try:
            d, (ip, _) = s.recvfrom(9000)
        except (socket.timeout, OSError):
            continue
        try:
            recs = dns_leggi(d)
        except (struct.error, IndexError):
            continue
        h = host.setdefault(ip, {"host": set(), "nomi": set(), "servizi": set()})
        for nome, t, dati in recs:
            if t == 12 and nome.startswith("_services."):
                tipi.add(dati)
            elif t == 12:
                h["servizi"].add(nome.removesuffix(".local"))
                h["nomi"].add(dati.split("._")[0])
            elif t == 1:
                h["nomi"].add(nome.removesuffix(".local"))
                x = host.setdefault(dati, {"host": set(), "nomi": set(), "servizi": set()})
                x["nomi"].add(nome.removesuffix(".local"))
                x["host"].add(nome.removesuffix(".local"))
    s.close()
    return {ip: {"host": sorted(v["host"]), "nomi": sorted(v["nomi"]), "servizi": sorted(v["servizi"])} for ip, v in host.items() if v["nomi"] or v["servizi"]}


def ascolta_ssdp(secondi: float) -> dict:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    s.sendto(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n", ("239.255.255.250", 1900))
    out, fine = {}, time.time() + secondi
    while time.time() < fine:
        try:
            d, (ip, _) = s.recvfrom(4096)
        except (socket.timeout, OSError):
            continue
        h = {k.strip().lower(): v.strip() for k, v in (r.split(":", 1) for r in d.decode("utf-8", "replace").split("\r\n")[1:] if ":" in r)}
        x = out.setdefault(ip, {"server": h.get("server", ""), "location": h.get("location", ""), "st": set()})
        x["st"].add(h.get("st", ""))
    s.close()
    for ip, x in out.items():   # nome amichevole e modello dal file di descrizione
        x["st"] = sorted(x["st"])
        if x["location"].startswith("http"):
            try:
                import xml.etree.ElementTree as ET
                xml = urllib.request.urlopen(x["location"], timeout=3).read(60000)
                for el in ET.fromstring(xml).iter():
                    tag = el.tag.rsplit("}", 1)[-1]
                    if tag in ("friendlyName", "manufacturer", "modelName") and el.text:
                        x[tag] = el.text.strip()
            except Exception:   # noqa: BLE001 - una descrizione rotta non ferma la scoperta
                pass
    return out


# ======================= host, servizi, web =======================
def reti_locali() -> list:
    r = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True)
    out = []
    for i in json.loads(r.stdout or "[]"):
        if i.get("ifname", "lo") == "lo" or i["ifname"].startswith(("docker", "br-", "veth", "virbr", "tap", "fw")):
            continue
        for a in i.get("addr_info", []):
            rete = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network
            if rete.prefixlen >= 8 and str(rete) not in out:
                out.append(str(rete))
    return out


def blocchi(reti: list) -> list:
    """Le reti grandi si scorrono a /24; sotto /24 si resta com'e'."""
    out = []
    for r in reti:
        n = ipaddress.ip_network(r, strict=False)
        out += [str(b) for b in n.subnets(new_prefix=24)] if n.prefixlen < 24 else [str(n)]
    return out


def trova_host(blocco: str) -> dict:
    """{ip: {"mac","produttore","nome"}} di chi risponde nel blocco."""
    out = {}
    if subprocess.run(["which", "nmap"], capture_output=True).returncode == 0:
        r = subprocess.run(["nmap", "-sn", "-n", "-PE", "-PS22,80,443,445", "-PA80", "-T4", "-oX", "-", blocco], capture_output=True, text=True, timeout=900)
        import xml.etree.ElementTree as ET
        for h in ET.fromstring(r.stdout).iter("host"):
            if h.find("status") is None or h.find("status").get("state") != "up":
                continue
            a = {x.get("addrtype"): x for x in h.findall("address")}
            if "ipv4" in a:
                out[a["ipv4"].get("addr")] = {"mac": (a["mac"].get("addr") if "mac" in a else "").lower(), "produttore": a["mac"].get("vendor", "") if "mac" in a else ""}
        return out
    ips = [str(x) for x in ipaddress.ip_network(blocco).hosts()]
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(lambda ip: subprocess.run(["ping", "-c1", "-W1", ip], capture_output=True), ips))
    for riga in Path("/proc/net/arp").read_text().splitlines()[1:]:
        c = riga.split()
        if c[2] != "0x0" and ipaddress.ip_address(c[0]) in ipaddress.ip_network(blocco):
            out[c[0]] = {"mac": c[3].lower(), "produttore": ""}
    return out


def tabella_arp() -> dict:
    """{ip: mac} dalla tabella ARP della macchina: completa i MAC che nmap non vede (container senza socket raw, reti raggiunte via router no)."""
    out = {}
    try:
        for riga in Path("/proc/net/arp").read_text().splitlines()[1:]:
            c = riga.split()
            if len(c) >= 4 and c[2] != "0x0" and c[3] != "00:00:00:00:00:00":
                out[c[0]] = c[3].lower()
    except OSError:
        pass
    return out


def pagina_web(ip: str, porta: int, tls: bool) -> dict:
    import ssl
    ctx = ssl._create_unverified_context() if tls else None
    try:
        r = urllib.request.urlopen(urllib.request.Request(f"{'https' if tls else 'http'}://{ip}:{porta}/", headers={"User-Agent": "owlnest-scoperta"}), timeout=4, context=ctx)
        corpo, h, stato = r.read(6000).decode("utf-8", "replace"), r.headers, r.status
    except urllib.error.HTTPError as e:
        corpo, h, stato = e.read(6000).decode("utf-8", "replace"), e.headers, e.code
    except Exception:   # noqa: BLE001
        return {}
    t = re.search(r"(?is)<title[^>]*>(.*?)</title>", corpo)
    return {"porta": porta, "stato": stato, "titolo": re.sub(r"\s+", " ", t.group(1)).strip()[:120] if t else "", "server": h.get("Server", ""),
            "accesso": (h.get("WWW-Authenticate") or "")[:100]}


# ======================= accessi con credenziali =======================
def tabella_mac(testo: str) -> list:
    """Da `bridge fdb show` (Linux) o `show mac address-table` (Cisco, HP, ...): [{"mac","porta","vlan"}]."""
    out = []
    for riga in testo.splitlines():
        m = MAC_RX.search(riga)
        if not m or "permanent" in riga or "static" in riga.lower() and "dev" in riga:
            continue
        mac = mac_norm(m.group(0))
        if not mac or mac.startswith(("01:00:5e", "33:33", "ff:ff")):
            continue
        d = re.search(r"\bdev (\S+)", riga)
        resto = (riga[:m.start()] + " " + riga[m.end():]).split()
        vlan = re.search(r"\bvlan (\d+)", riga)
        if d:
            porta, v = d.group(1), vlan.group(1) if vlan else None
        else:   # tabelle degli apparati di rete: la porta e' l'ultima parola, la VLAN il primo numero
            porta = resto[-1] if resto else ""
            v = next((x for x in resto if x.isdigit() and 1 <= int(x) <= 4094), None)
        out.append({"mac": mac, "porta": porta, "vlan": int(v) if v else None})
    return out


def vicini_ip(testo: str) -> list:
    return [{"ip": m.group(1), "porta": m.group(2), "mac": m.group(3)} for m in re.finditer(r"(?m)^(\d+\.\d+\.\d+\.\d+) dev (\S+) lladdr (\S+)", testo)]


def vlan_linux(testo: str) -> dict:
    """{porta: [vlan, ...], "pvid": {porta: vlan}} da `bridge vlan show`."""
    out, porta = {}, ""
    for riga in testo.splitlines():
        c = riga.split()
        if not c or c[0] == "port":
            continue
        if not riga[0].isspace():
            porta, c = c[0], c[1:]
        if c and c[0].isdigit():
            out.setdefault(porta, []).append(int(c[0]))
            if "PVID" in riga:
                out.setdefault("pvid", {})[porta] = int(c[0])
    return out


COMANDI_LINUX = ("uname -a; echo '#fdb'; bridge fdb show 2>&1; echo '#vlan'; bridge vlan show 2>&1; echo '#neigh'; ip neigh 2>&1; "
                 "echo '#lldp'; lldpctl -f keyvalue 2>&1; echo '#os'; cat /etc/os-release 2>&1 | head -4")
COMANDI_RETE = ("show version", "show mac address-table", "show mac-address-table", "show vlan brief", "show lldp neighbors detail")


def ssh_esegui(ip: str, utente: str, password: str, comando: str, timeout: int = 40) -> tuple[int, str]:
    """ssh con password passata via SSH_ASKPASS (niente sshpass): la password resta nell'ambiente del processo, non nella riga di comando."""
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
        f.write('#!/bin/sh\nprintf "%s\\n" "$OWLNEST_PW"\n')
    os.chmod(f.name, 0o700)
    env = {**os.environ, "SSH_ASKPASS": f.name, "SSH_ASKPASS_REQUIRE": "force", "OWLNEST_PW": password, "DISPLAY": ":0"}
    try:
        r = subprocess.run(["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=8", "-o", "NumberOfPasswordPrompts=1",
                            "-o", "PubkeyAuthentication=no", "-o", "KbdInteractiveAuthentication=no", f"{utente}@{ip}", comando],
                           capture_output=True, text=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return 124, "tempo scaduto"
    finally:
        os.unlink(f.name)


def analizza_ssh(ip: str, utente: str, password: str) -> dict:
    rc, out = ssh_esegui(ip, utente, password, COMANDI_LINUX)
    if rc == 255 or "Permission denied" in out:
        return {"ok": False, "errore": "autenticazione rifiutata" if "Permission denied" in out else out.strip().splitlines()[-1][:120] if out.strip() else "non raggiungibile"}
    blocchi_ = re.split(r"(?m)^#(fdb|vlan|neigh|lldp|os)\n", out)
    sistema, parti = blocchi_[0].strip(), dict(zip(blocchi_[1::2], blocchi_[2::2]))
    linux = sistema.startswith("Linux")
    d = {"ok": True, "utente": utente, "sistema": sistema[:200] if linux else ""}
    if linux:
        d.update(fdb=tabella_mac(parti.get("fdb", "")), vlan=vlan_linux(parti.get("vlan", "")), vicini=vicini_ip(parti.get("neigh", "")),
                 lldp=sorted({(m.group(1), m.group(2)) for m in re.finditer(r"lldp\.(\w+)\.chassis\.name=(.*)", parti.get("lldp", ""))}))
    else:   # shell di un apparato di rete: si provano i comandi piu' comuni uno alla volta
        testi = {c: ssh_esegui(ip, utente, password, c)[1] for c in COMANDI_RETE}
        d["sistema"] = (testi["show version"].strip().splitlines() or [""])[0][:200]
        d["fdb"] = tabella_mac(testi["show mac address-table"] + "\n" + testi["show mac-address-table"])
        d["vlan"] = {"elenco": testi["show vlan brief"][:1500]}
        d["lldp_testo"] = testi["show lldp neighbors detail"][:1500]
    return d


# ======================= classificazione =======================
TIPI = (
    ("switch", r"switch|catalyst|procurve|gs1\d\d|xgs|gs1900|edgeswitch|\bsg\d{3}|dgs-|tl-sg|\busw\b|prosafe|bridge-id"),
    ("hypervisor", r"proxmox virtual|proxmox ve\b|esxi|vmware esx|hyper-v|libvirt|\b3128/"),
    ("access point", r"access ?point|\buap\b|capsman|\bwap\d|\beap\d|openwrt|dd-wrt|unifi"),
    ("router", r"router|routeros|mikrotik|pfsense|opnsense|edgerouter|fritz|vyos|gateway|firewall|fortigate|sophos|draytek|freebsd.*\b(80|443)/"),
    ("nas", r"synology|qnap|diskstation|truenas|openmediavault|\bnas\b"),
    ("stampante", r"printer|laserjet|jetdirect|epson|brother|canon|cups|\bipp\b|9100/"),
    ("telecamera", r"camera|hikvision|dahua|reolink|ezviz|onvif|rtsp"),
    ("tv/media", r"roku|chromecast|bravia|webos|sonos|mediarenderer|apple tv|dlna|firestick"),
    ("telefono", r"iphone|ipad|android|galaxy|\bsm-[a-z]"),
    ("pc", r"windows|microsoft|3389/|macbook|imac"),
    ("server", r"linux|ubuntu|debian|apache|nginx|openssh|docker"),
)
GESTIBILI = {"switch", "access point", "router", "hypervisor", "nas"}


def testo_host(h: dict) -> str:
    """Tutto quello che si sa di un apparato, in minuscolo, per riconoscerlo con espressioni regolari."""
    return " ".join([h.get("produttore", ""), h.get("os", ""), h.get("ruolo", ""), (h.get("snmp") or {}).get("descr", ""),
                     " ".join(f"{s['porta']}/ {s.get('prodotto', '')} {s.get('nome', '')}" for s in h.get("servizi", [])),
                     " ".join(f"{w.get('titolo', '')} {w.get('server', '')}" for w in h.get("web", [])),
                     " ".join((h.get("mdns") or {}).get("servizi", [])), " ".join(h.get("nomi", [])),
                     (h.get("ssdp") or {}).get("server", ""), (h.get("ssdp") or {}).get("modelName", "")]).lower()


def classifica(h: dict) -> dict:
    """tipo, se e' un apparato gestibile, come analizzarlo e se e' gia' stato capito."""
    testo = testo_host(h)
    tipo = next((t for t, rx in TIPI if re.search(rx, testo)), "sconosciuto")
    porte = {s["porta"] for s in h.get("servizi", [])}
    metodi = (["snmp"] if tipo in GESTIBILI or tipo == "sconosciuto" else []) + (["ssh"] if 22 in porte else []) + (["web"] if h.get("web") else [])
    capito = bool(h.get("snmp") or (h.get("ssh") or {}).get("ok") or (h.get("driver") or {}).get("dati"))
    # da analizzare: un apparato gestibile non ancora capito, o uno sconosciuto con una porta di gestione aperta
    da_analizzare = not capito and (tipo in GESTIBILI - {"nas", "hypervisor"} or (tipo == "sconosciuto" and bool(h.get("web") or 22 in porte)))
    return {"tipo": tipo, "gestibile": tipo in GESTIBILI, "analizzabile_con": metodi, "capito": capito, "da_analizzare": da_analizzare}


# ======================= regia =======================
def leggi_json(nome: str, difetto):
    try:
        return json.loads((DATA / nome).read_text())
    except (OSError, ValueError):
        return difetto


def stato(**k) -> None:
    scrivi("scoperta_stato.json", {"in_corso": True, **k})


def aspetta_permesso(m, ip: str, acc: dict, attesa: int) -> None:
    """OpenWISP sta portando all'AP il permesso di cambiare le VLAN: aspetta che arrivi e che l'agente abbia finito."""
    fine = time.monotonic() + attesa
    while True:
        try:
            if m.ha_permesso(ip, acc):
                break
        except drivers.ErroreDriver:   # mentre applica, l'AP puo' non rispondere
            pass
        if time.monotonic() >= fine:
            raise drivers.ErroreDriver("OpenWISP non ha ancora consegnato all'access point il permesso di cambiare le VLAN: non e' cambiato niente, riprova fra qualche minuto")
        time.sleep(5)
    time.sleep(20)   # dopo aver applicato, l'agente prova la connessione e se non va rimette la configurazione di prima: non bisogna toccare la rete in quel momento


def azione(ric: dict) -> None:
    """Un'azione su un apparato (per ora: VLAN di una porta). L'esito va in scoperta_azione.json; le password arrivano solo nella richiesta."""
    a = ric["azione"]
    esito = {"id": a.get("id", ""), "ip": a.get("ip", ""), "ok": False, "errore": "azione sconosciuta"}
    try:
        if a.get("tipo") == "vlan_porta":
            acc = next((c for c in ric.get("accessi_noti", []) if c["ip"] == a["ip"] and c["tipo"] == "web"), None)
            m = next((d for d in drivers.carica() if d.MANIFEST["nome"] == (acc or {}).get("driver")), None) if acc else None
            if m is None:
                esito["errore"] = "nessun accesso salvato per questo apparato: inseriscilo nella sua scheda"
            elif not hasattr(m, "imposta_porta"):
                esito["errore"] = "questo tipo di apparato non si imposta da qui"
            else:
                args = (a["ip"], acc, int(a["porta"]), int(a["pvid"]), [int(x) for x in a.get("tagged", [])])
                try:
                    r = m.imposta_porta(*args)
                except drivers.SenzaPermesso:
                    if not a.get("attesa_permesso"):
                        raise
                    aspetta_permesso(m, a["ip"], acc, int(a["attesa_permesso"]))
                    r = m.imposta_porta(*args)
                dopo = drivers.esegui(m, a["ip"], acc)   # rilegge: la scheda mostra lo stato vero
                ris = leggi_json("scoperta.json", {})
                if dopo["ok"]:
                    ris.setdefault("host", {}).setdefault(a["ip"], {})["driver"] = {"nome": dopo["driver"], "dati": dopo["dati"]}
                    scrivi("scoperta.json", ris)
                esito = {"id": a.get("id", ""), "ip": a["ip"], "ok": True, "prima": r.get("prima")}
    except drivers.ErroreDriver as e:
        esito["errore"] = str(e)[:200]
    except Exception as e:   # noqa: BLE001
        esito["errore"] = f"{type(e).__name__}: {e}"[:200]
    scrivi("scoperta_azione.json", {**esito, "quando": time.strftime("%Y-%m-%dT%H:%M:%S")})


def main() -> None:
    ric_p = DATA / "scoperta_richiesta.json"
    if not ric_p.exists():
        return
    ric = json.loads(ric_p.read_text())
    ric_p.unlink()
    if ric.get("azione"):
        return azione(ric)
    t0, limite = time.time(), time.time() + 60 * int(ric.get("max_minuti", 180))
    ris = leggi_json("scoperta.json", {})
    host: dict = ris.get("host", {})
    cred = leggi_json("credenziali.json", [])
    gestiti = set(ric.get("gestiti", []))
    solo = ric.get("solo")
    comunita = [*COMMUNITY, *[c["community"] for c in cred if c.get("tipo") == "snmp" and c.get("community")]]
    try:
        if not solo:
            reti = ric.get("reti") or list(dict.fromkeys([*reti_locali(), *(ric.get("vlan") or [])]))
            bl = blocchi(reti)
            stato(fase="host", fatti=0, totale=len(bl), inizio=t0)
            for n, b in enumerate(bl):
                if time.time() > limite:
                    break
                try:
                    for ip, v in trova_host(b).items():
                        host.setdefault(ip, {}).update(v)
                except Exception as e:   # noqa: BLE001 - un blocco che fallisce non ferma gli altri
                    print(f"blocco {b}: {e}", file=sys.stderr)
                stato(fase="host", fatti=n + 1, totale=len(bl), inizio=t0)
                scrivi("scoperta.json", {**ris, "host": host, "reti": reti})
            for ip, mac in tabella_arp().items():
                if ip in host and not host[ip].get("mac"):
                    host[ip]["mac"] = mac
            stato(fase="ascolto", inizio=t0)
            sec = float(ric.get("ascolto", 45))
            with ThreadPoolExecutor(3) as ex:
                f_lldp, f_mdns, f_ssdp = ex.submit(ascolta_lldp, sec), ex.submit(ascolta_mdns, min(sec, 20)), ex.submit(ascolta_ssdp, min(sec, 10))
                ris["lldp"], mdns, ssdp = f_lldp.result(), f_mdns.result(), f_ssdp.result()
            for ip, v in mdns.items():
                host.setdefault(ip, {})["mdns"] = v
                host[ip]["nomi"] = sorted(set(host[ip].get("nomi", [])) | set(v["nomi"]))
            for ip, v in ssdp.items():
                host.setdefault(ip, {})["ssdp"] = v
            stato(fase="servizi", fatti=0, totale=len(host), inizio=t0)
            ips = sorted(host, key=ipaddress.ip_address)
            for i in range(0, len(ips), 32):   # nmap a gruppi: si vede l'avanzamento e un blocco lento non ferma tutto
                if time.time() > limite:
                    break
                r = subprocess.run(["nmap", "-O", "--osscan-guess", "-sV", "--version-light", "-p", PORTE_NMAP, "-T4", "-Pn", "-n", "-oX", "-", *ips[i:i + 32]],
                                   capture_output=True, text=True, timeout=1800) if subprocess.run(["which", "nmap"], capture_output=True).returncode == 0 else None
                for ip, v in (leggi_nmap(r.stdout) if r and r.stdout.strip() else {}).items():
                    host[ip].update(v)
                stato(fase="servizi", fatti=min(i + 32, len(ips)), totale=len(ips), inizio=t0)
            web = [(ip, s["porta"], s["porta"] in (443, 8006, 8443, 9443) or "ssl" in s.get("nome", "")) for ip, h in host.items() for s in h.get("servizi", [])
                   if s["porta"] in (80, 443, 3000, 5000, 8000, 8006, 8080, 8123, 8443, 9000, 9443, 10000) or "http" in s.get("nome", "")]
            with ThreadPoolExecutor(16) as ex:
                for (ip, *_), r in zip(web, ex.map(lambda a: pagina_web(*a), web)):
                    if r:
                        host[ip].setdefault("web", []).append(r)
            scrivi("scoperta.json", {**ris, "host": host})
            stato(fase="snmp", inizio=t0)

            def prova_snmp(ip):
                for c in comunita:
                    try:
                        if d := snmp_dispositivo(ip, c):
                            return ip, d
                    except Exception as e:   # noqa: BLE001 - un apparato che risponde male non ferma gli altri
                        print(f"snmp {ip}: {e}", file=sys.stderr)
                return ip, None
            with ThreadPoolExecutor(32) as ex:
                for ip, d in ex.map(prova_snmp, list(host)):
                    if d:
                        host[ip]["snmp"] = d
            scrivi("scoperta.json", {**ris, "host": host})
            stato(fase="percorsi", inizio=t0)
            hops = set()
            for b in bl[:6]:
                primo = str(next(ipaddress.ip_network(b).hosts()))
                r = subprocess.run(["traceroute", "-n", "-w1", "-q1", "-m10", primo], capture_output=True, text=True, timeout=60) if subprocess.run(["which", "traceroute"], capture_output=True).returncode == 0 else None
                hops |= set(re.findall(r"^\s*\d+\s+(\d+\.\d+\.\d+\.\d+)", r.stdout, re.M)) if r else set()
            ris["router_intermedi"] = sorted(hops)
        # accessi con credenziali (anche per un solo dispositivo, quando l'utente ha appena inserito utente e password)
        stato(fase="accessi", inizio=t0)
        esiti = ris.get("esiti", {})
        elenco_driver = drivers.carica()
        for c in [*cred, *ric.get("accessi_noti", [])]:   # accessi_noti: quelli che owlnest ha gia' (.env), passano solo in questa richiesta
            for ip in ([c["ip"]] if c["ip"] != "*" else list(host)):
                if c["tipo"] == "web":   # gli accessi gia' noti riguardano anche apparati fuori dalle reti scandite (es. lo switch sul lato WAN)
                    host.setdefault(ip, {})
                if solo and ip not in solo or ip not in host:
                    continue
                try:
                    if c["tipo"] == "snmp" and (d := snmp_dispositivo(ip, c.get("community", ""))):
                        host[ip]["snmp"], esiti[c["id"]] = d, {"ok": True}
                    elif c["tipo"] == "ssh":
                        d = analizza_ssh(ip, c["utente"], c["password"])
                        esiti[c["id"]] = {"ok": d["ok"], **({"errore": d["errore"]} if not d["ok"] else {})}
                        if d["ok"]:
                            host[ip]["ssh"] = d
                    elif c["tipo"] == "snmp":
                        esiti[c["id"]] = {"ok": False, "errore": "nessuna risposta SNMP con quella community"}
                    elif c["tipo"] == "web":
                        m = drivers.scegli(testo_host(host[ip]), elenco_driver, c.get("driver", ""))
                        if m is None:
                            esiti[c["id"]] = {"ok": False, "errore": "nessun driver riconosce questo apparato"}
                            continue
                        r = drivers.esegui(m, ip, c)
                        esiti[c["id"]] = {"ok": r["ok"], **({"errore": r["errore"]} if not r["ok"] else {"driver": r["driver"]})}
                        if r["ok"]:
                            host[ip]["driver"] = {"nome": r["driver"], "dati": r["dati"]}
                except Exception as e:   # noqa: BLE001
                    esiti[c["id"]] = {"ok": False, "errore": f"{type(e).__name__}: {e}"[:120]}
        for ip, h in host.items():
            h.update(classifica(h))
        ris.update(host=host, esiti=esiti, quando=datetime.now(timezone.utc).isoformat(),
                   da_analizzare=sorted((ip for ip, h in host.items() if h["da_analizzare"] and ip not in gestiti), key=ipaddress.ip_address))
        scrivi("scoperta.json", ris)
        scrivi("scoperta_stato.json", {"in_corso": False, "durata": int(time.time() - t0), "host": len(host)})
    except Exception as e:
        scrivi("scoperta_stato.json", {"in_corso": False, "errore": f"{type(e).__name__}: {e}"})
        raise


if __name__ == "__main__":
    main()
