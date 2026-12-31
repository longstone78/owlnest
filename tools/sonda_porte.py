#!/usr/bin/env python3
"""Trova da quale porta di quale switch passa ogni dispositivo.

Come: legge i contatori di tutte le porte, manda traffico al dispositivo, rilegge. Il traffico va in un verso solo:
su ogni switch entra dalla porta verso la sonda ed esce da quella verso il dispositivo. Serve perche' gli switch di casa non espongono
la tabella MAC (Zyxel XGS1250-12 web: nessuna; Netgear GS105E Plus: nessuna).

Un access point OpenWrt con piu' cavi fa anche lui da switch, ma conta solo il traffico diretto a se'
stesso. Per sapere su quale sua porta sta un dispositivo gli si manda un ping con mittente l'access point:
la risposta va all'access point, ed entra dalla porta giusta. Pochi pacchetti, solo nella rete locale.

Gira come root sulla macchina di owlnest (rete locale, ping -f, NSDP in broadcast) e parla
con owlnest solo tramite file in DATA:
  porte_richiesta.json  <- scritto da owlnest: {"bersagli": [{"mac":..., "ip":...}]}
  porte_stato.json      -> avanzamento
  porte.json            -> risultato
Uso: sonda_porte.py [cartella_app]   (default /opt/owlnest; se non c'e' la richiesta esce)
"""
import base64, hashlib, http.cookiejar, json, os, random, re, secrets, socket, struct, subprocess, sys, time
import urllib.parse, urllib.request
from datetime import datetime, timezone
from pathlib import Path

APP = Path(sys.argv[1] if len(sys.argv) > 1 else "/opt/owlnest")
DATA = APP / "data"
PING = 2000      # pacchetti per bersaglio
DIM = 1400       # byte per pacchetto
# shortcut: la sonda non vede due bersagli insieme; i ping sono uno alla volta, ~5 s ciascuno.


def leggi_env() -> dict:
    return dict(r.split("=", 1) for r in (APP / ".env").read_text().splitlines() if "=" in r and not r.startswith("#"))


def scrivi(nome: str, obj: dict) -> None:
    tmp = DATA / (nome + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False))
    tmp.replace(DATA / nome)


# ---------- Zyxel (web, login RSA). I contatori sono in PACCHETTI. ----------
class Zyxel:
    def __init__(self, base: str, password: str):
        self.base, self.password = base.rstrip("/"), password
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.tok = secrets.token_hex(8)

    def _url(self, tipo: str, cmd: str) -> str:
        q = f"cmd={cmd}&dummy={int(time.time() * 1000)}"
        return f"{self.base}/cgi/{tipo}.cgi?{q}&bj4={hashlib.md5(q.encode()).hexdigest()}"

    def _get(self, cmd: str) -> dict:
        return json.loads(self.op.open(self._url("get", cmd), timeout=10).read().decode(errors="replace"))

    def _post(self, cmd: str, body: str) -> str:
        return self.op.open(urllib.request.Request(self._url("set", cmd), data=body.encode()), timeout=10).read().decode(errors="replace")

    def accedi(self) -> None:
        n = int(self._get("home_loginInfo")["data"]["modulus"], 16)
        k = (n.bit_length() + 7) // 8
        pw = self.password.encode()
        ps = bytes(secrets.choice(range(1, 256)) for _ in range(k - len(pw) - 3))
        cifrata = base64.b64encode(pow(int.from_bytes(b"\x00\x02" + ps + b"\x00" + pw, "big"), 0x10001, n).to_bytes(k, "big")).decode()
        r = json.loads(self._post("home_loginAuth", f"_ds=1&authId=&password={urllib.parse.quote(cifrata, safe='')}&xsrfToken={self.tok}&_de=1"))
        for _ in range(8):
            st = json.loads(self._post("home_loginStatus", f"_ds=1&authId={r.get('authId', '')}&xsrfToken={self.tok}&_de=1")).get("data", {}).get("status")
            if st == "ok":
                return
            if st == "fail":
                raise RuntimeError("Zyxel: password rifiutata")
            time.sleep(1)
        raise RuntimeError("Zyxel: login scaduto")

    def contatori(self) -> dict:
        return {i + 1: tuple(p) for i, p in enumerate(self._get("home_linkData")["data"]["Stats"])}

    def esci(self) -> None:
        try:
            self._post("home_logout", f"_ds=1&empty=1&xsrfToken={self.tok}&_de=1")
        except Exception:
            pass


# ---------- Netgear ProSAFE Plus (NSDP, UDP 63321/63322). Contatori in BYTE. ----------
def _iface() -> str:
    return subprocess.run(["ip", "-o", "route", "get", "1.1.1.1"], capture_output=True, text=True).stdout.split(" dev ")[1].split()[0]


class Nsdp:
    def __init__(self):
        self.iface = _iface()
        self.mac = bytes.fromhex(Path(f"/sys/class/net/{self.iface}/address").read_text().strip().replace(":", ""))

    def _chiedi(self, mac_switch: bytes, tlvs: list, attesa: float = 3, tutti: bool = False, op: int = 1, dest: str = "255.255.255.255"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.iface.encode())
        s.bind(("", 63321)); s.settimeout(0.5)
        seq = random.randint(1, 0xfffe)
        pkt = (bytes([1, op, 0, 0]) + b"\0" * 4 + self.mac + mac_switch + b"\0\0" + struct.pack(">H", seq) + b"NSDP" + b"\0" * 4
               + b"".join(struct.pack(">HH", t, len(v)) + v for t, v in ((x if isinstance(x, tuple) else (x, b"")) for x in tlvs)) + b"\xff\xff\x00\x00")
        s.sendto(pkt, (dest, 63322))
        fine, ris = time.time() + attesa, []
        while time.time() < fine:
            try:
                d, _ = s.recvfrom(4096)
            except socket.timeout:
                continue
            if d[1] != op + 1 or d[8:14] != self.mac or struct.unpack(">H", d[22:24])[0] != seq:
                continue
            tl, p = {}, 32
            while p + 4 <= len(d):
                t, n = struct.unpack(">HH", d[p:p + 4]); v = d[p + 4:p + 4 + n]; p += 4 + n
                if t == 0xffff:
                    break
                tl.setdefault(t, []).append(v)
            tl["esito"] = [d[2:4]]   # 0 = comando riuscito
            ris.append(tl)
            if not tutti:
                break
        s.close()
        return ris

    def trova(self) -> dict:
        """{nome: (mac_bytes, ip)} degli switch che rispondono in broadcast."""
        out = {}
        for tl in self._chiedi(b"\0" * 6, [0x0003, 0x0004, 0x0006], tutti=True):
            if 4 in tl:
                nome = tl.get(3, [b""])[0].rstrip(b"\0").decode(errors="replace").strip()
                out[nome or tl[4][0].hex(":")] = (tl[4][0], socket.inet_ntoa(tl[6][0]) if 6 in tl else "")
        return out

    def contatori(self, mac: bytes) -> dict:
        r = self._chiedi(mac, [0x1000])
        return {v[0]: (int.from_bytes(v[1:9], "big"), int.from_bytes(v[9:17], "big")) for v in (r[0].get(0x1000, []) if r else [])}


def in_rete(ip: str) -> bool:
    """True se il bersaglio e' sulla stessa rete della sonda: oltre un router il traffico ripassa dagli stessi switch e confonde."""
    r = subprocess.run(["ip", "-o", "route", "get", ip], capture_output=True, text=True)
    return r.returncode == 0 and " via " not in r.stdout


def risponde(ip: str) -> bool:
    if subprocess.run(["ping", "-c", "2", "-W", "1", "-q", ip], capture_output=True).returncode == 0:
        return True   # chi ignora il ping risponde comunque ad ARP: basta per misurarlo
    return "REACHABLE" in subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True).stdout


def spingi(ip: str) -> None:
    """Traffico in un verso solo (UDP porta 9, "discard"): su ogni switch entra dalla parte della sonda ed esce verso il bersaglio."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for i in range(PING):
            try:
                s.sendto(b"o" * DIM, (ip, 9))
            except OSError:   # "porta chiusa" del pacchetto precedente: normale
                pass
            if i % 20 == 19:
                time.sleep(0.005)
    finally:
        s.close()


def mosse(a: dict, b: dict, fondo: dict, durata: float, atteso: float) -> tuple[set, set]:
    """(porte da cui e' entrato, porte da cui e' uscito) il traffico di prova. a, b: {porta: (entrati, usciti)}; fondo: lo stesso, al secondo."""
    return tuple({p for p, v in b.items() if p in a and v[k] - a[p][k] - fondo.get(p, (0, 0))[k] * durata > atteso * 0.6} for k in (0, 1))


def dubbi(passaggi: dict, tab: dict) -> dict:
    """{switch: {mac: porta}} per chi muove piu' porte (es. un router il cui traffico viene copiato a un'altra macchina): tolta la porta
    della sonda ne resta una sola. Indizio, non misura: la mappa lo usa solo per il router."""
    out: dict = {}
    for mac, sw in passaggi.items():
        for n, (entra, esce) in sw.items():
            sonda = tab.get(n, {}).get("sonda")
            if max(len(entra), len(esce)) > 1 and sonda in entra and len(esce - {sonda}) == 1:
                out.setdefault(n, {})[mac] = next(iter(esce - {sonda}))
    return out


def tabelle(misure: dict, nomi: list, remoti: set = frozenset()) -> dict:
    """{switch: {"sonda": porta, "mac": {mac: porta}}}, come la tabella MAC di uno switch gestito.

    misure: {mac: {switch: (porta di entrata o None, porta di uscita o None)}}. Uno switch che non vede passare il traffico
    ha il bersaglio dalla stessa parte della sonda; se il traffico entra e non esce, il bersaglio e' lo switch stesso.
    remoti: bersagli oltre un router (altre VLAN): il traffico passa dal router, quindi "non e' passato niente" non dice dove stanno."""
    out = {}
    for n in nomi:
        entrate = [m[n][0] for m in misure.values() if n in m and m[n][0] is not None]
        if not entrate:
            continue
        sonda = max(set(entrate), key=entrate.count)
        mac = {}
        for t, m in misure.items():
            if n not in m:   # misura dubbia
                continue
            entra, esce = m[n]
            if entra is None and esce is None:
                if t not in remoti:
                    mac[t] = sonda
            elif entra == sonda and esce is not None:
                mac[t] = esce
        out[n] = {"sonda": sonda, "mac": mac}
    return out


def prova(bersagli: list, env: dict, avanzamento) -> dict:
    ip_sw, assenti = {}, []
    sorgenti = {}   # nome -> (funzione contatori, traffico atteso in unita' del contatore, "pacchetti"/"byte")
    zy = None
    if env.get("SWITCH_ZYXEL_URL") and env.get("SWITCH_ZYXEL_PASSWORD"):
        zy = Zyxel(env["SWITCH_ZYXEL_URL"], env["SWITCH_ZYXEL_PASSWORD"])
        try:
            zy.accedi()
            sorgenti["zyxel"] = (zy.contatori, PING, "pacchetti")
            ip_sw["zyxel"] = urllib.parse.urlsplit(env["SWITCH_ZYXEL_URL"]).hostname or ""
        except OSError as e:   # spento o tolto: la mappa si fa con gli altri. Una password rifiutata invece ferma la ricerca e si vede nel pannello
            print(f"zyxel non raggiungibile, lo salto: {e}", file=sys.stderr)
            assenti.append(urllib.parse.urlsplit(env["SWITCH_ZYXEL_URL"]).hostname or "")
            zy = None
    try:
        ns = Nsdp()
        for nome, (mac, ip) in ns.trova().items():
            sorgenti[nome] = ((lambda m=mac: ns.contatori(m)), PING * DIM, "byte")
            ip_sw[nome] = ip
        def foto():
            out = {}
            for n, (f, _, _) in sorgenti.items():
                try:
                    out[n] = f()
                except OSError:   # staccato durante la ricerca: vale come uno switch che non risponde
                    out[n] = {}
            return out
        t0 = time.time(); a = foto(); time.sleep(4); b = foto(); riposo = time.time() - t0
        fondo = {n: {p: tuple(max(0, y - x) / riposo for x, y in zip(a[n].get(p, v), v)) for p, v in b[n].items()} for n in b}   # unita' al secondo
        risultati, misure, grezzi, remoti = {}, {}, {}, set()
        noti = {t["ip"] for t in bersagli}
        # gli switch stessi: servono a sapere da quale loro porta si arriva alla sonda
        tutti = bersagli + [{"mac": f"switch:{n}", "ip": ip} for n, ip in ip_sw.items() if ip and ip not in noti]
        for i, t in enumerate(tutti):
            avanzamento(i, len(tutti), t.get("ip"))
            ip, locale = t["ip"], in_rete(t["ip"])
            speciale = t["mac"] == "internet" or t["mac"].startswith("switch:")
            if not risponde(ip):
                risultati[t["mac"]] = {"visto": False, "porte": []}
                continue
            passaggi: dict = {}
            for giro in range(2):   # seconda misura solo per gli switch in cui la prima e' ambigua
                a = foto(); t1 = time.time()
                spingi(ip)
                time.sleep(1)
                b = foto(); durata = time.time() - t1
                for n, (_, atteso, _) in sorgenti.items():
                    if a[n] and b[n]:   # uno switch che non ha risposto non va preso per "non e' passato niente"
                        m = mosse(a[n], b[n], fondo[n], durata, atteso)
                        passaggi[n] = tuple(x & y for x, y in zip(passaggi[n], m)) if n in passaggi else m
                if all(n in passaggi and len(passaggi[n][0]) <= 1 and len(passaggi[n][1]) <= 1 for n in sorgenti):
                    break
            netti = {n: tuple(next(iter(x), None) for x in m) for n, m in passaggi.items() if max(map(len, m)) <= 1}
            if not locale and not speciale:   # altra VLAN: vale solo per gli switch attraversati in un verso solo
                remoti.add(t["mac"])
                misure[t["mac"]] = netti
                risultati[t["mac"]] = {"visto": False, "porte": []}
                continue
            if t["mac"].startswith("switch:") or locale:
                misure[t["mac"]], grezzi[t["mac"]] = netti, passaggi
            if not t["mac"].startswith("switch:"):
                risultati[t["mac"]] = {"visto": True, "porte": [[n, p] for n, m in passaggi.items() for p in sorted(m[0] | m[1])]}
            if t["mac"] == "internet":
                risultati["internet"]["uscite"] = {n: m[1] for n, m in netti.items() if m[1] is not None}
                misure["switch:internet"] = {n: m for n, m in netti.items() if m[0] is not None}
        tab = {n: {**v, "mac": {m: p for m, p in v["mac"].items() if ":" in m and not m.startswith("switch:")}} for n, v in tabelle(misure, list(sorgenti), remoti).items()}
        for n, v in dubbi(grezzi, tab).items():
            tab[n]["dubbi"] = v
        return {"switch": {n: {"unita": u, "ip": ip_sw.get(n, "")} for n, (_, _, u) in sorgenti.items()}, "dispositivi": risultati, "tabelle": tab, "assenti": assenti}
    finally:
        if zy:
            zy.esci()


# ---------- access point OpenWrt usati come switch ----------
PING_AP = 150    # richieste per prova


def _somma(b: bytes) -> int:
    s = sum(struct.unpack(f">{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def ping_per_conto(mittente: str, dest: str, quanti: int = PING_AP, pausa: float = 0.004) -> None:
    """Richieste di ping a dest la cui risposta va a mittente (lo stesso effetto di un ping lanciato da li')."""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    try:
        for i in range(quanti):
            corpo = struct.pack(">HH", 0x4f57, i) + b"o" * (DIM - 8)
            icmp = struct.pack(">BBH", 8, 0, _somma(b"\x08\0\0\0" + corpo)) + corpo
            s.sendto(struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), i + 1, 0, 64, 1, 0, socket.inet_aton(mittente), socket.inet_aton(dest)) + icmp, (dest, 0))
            time.sleep(pausa)
    finally:
        s.close()


def porta_mossa(prove: list, atteso: float) -> str:
    """prove: [{porta: byte entrati oltre il fondo}]. La porta che si muove in tutte le prove; "" se nessuna o piu' di una."""
    mosse = [{p for p, v in x.items() if v > atteso * 0.6} for x in prove]
    comuni = set.intersection(*mosse) if mosse else set()
    return comuni.pop() if len(comuni) == 1 else ""


def password_ap() -> dict:
    """{nome AP: password} scritte da owlnest; chi non c'e' ha ancora quella comune del .env."""
    try:
        return json.loads((DATA / "ap_password.json").read_text())
    except (OSError, ValueError):
        return {}


def _entra_ap(entra, password: list) -> str:
    """Prova le password in ordine: mentre owlnest la cambia puo' valere ancora quella vecchia."""
    prove = [p for p in password if p] or [""]
    for p in prove[:-1]:
        try:
            return entra(p)
        except Exception:   # noqa: BLE001 - decide l'ultima
            pass
    return entra(prove[-1])


def porte_ap(ap: list, bersagli: list, env: dict, avanzamento, manda=ping_per_conto, attesa=time.sleep) -> dict:
    """{nome AP: {"ip", "su": [porte con un cavo], "porte": {mac: porta}}} per gli access point con almeno due cavi collegati."""
    from drivers.openwrt import _entra, _ubus_di
    out = {}
    for a in ap:
        try:
            ubus = _ubus_di(a["ip"])
            sid = _entra_ap(lambda p: _entra(ubus, {"utente": env.get("UBUS_HUB_USER", ""), "password": p}), [password_ap().get(a["nome"]), env.get("UBUS_HUB_PASSWORD", "")])
            def entrati(ubus=ubus, sid=sid):
                return {k: v["statistics"]["rx_bytes"] for k, v in ubus(sid, "network.device", "status").items()
                        if v.get("devtype") in ("dsa", "ethernet") and v.get("carrier") and v.get("statistics")}
            stato_dev = ubus(sid, "network.device", "status")
            membri = {k for k in (stato_dev.get("br-lan") or {}).get("bridge-members") or [] if (stato_dev.get(k) or {}).get("devtype") in ("dsa", "ethernet")}
            su = sorted(k for k in membri if stato_dev[k].get("carrier"))
            if len(su) < 2:
                continue   # un cavo solo: e' quello verso la rete, dietro non c'e' niente
            foto = lambda: {k: v for k, v in entrati().items() if k in membri}
            t0 = time.time(); f0 = foto(); attesa(3); f1 = foto(); riposo = max(time.time() - t0, 0.001)
            fondo = {k: max(0, f1[k] - f0.get(k, f1[k])) / riposo for k in f1}
            porte = {}
            for i, t in enumerate(bersagli):
                if t["ip"] == a["ip"] or t.get("wifi"):   # verso un client Wi-Fi il nostro stesso ping attraversa l'AP e muoverebbe la porta sbagliata
                    continue
                avanzamento(i, len(bersagli), t["ip"])
                for quanti, pausa in ((PING_AP, 0.004), (PING_AP // 2, 0.04)):   # seconda andatura per gli apparati lenti a rispondere
                    prove = []
                    for _ in range(2):
                        b0, t1 = foto(), time.time()
                        manda(a["ip"], t["ip"], quanti, pausa)
                        attesa(0.4)
                        b1 = foto(); durata = time.time() - t1
                        prove.append({k: v - b0.get(k, v) - fondo.get(k, 0) * durata for k, v in b1.items()})
                    if p := porta_mossa(prove, quanti * DIM):
                        porte[t["mac"]] = p
                        break
            out[a["nome"]] = {"ip": a["ip"], "su": su, "porte": porte}
        except Exception as e:   # un access point che non risponde non deve fermare la ricerca
            print(f"access point {a.get('nome')}: {type(e).__name__}: {e}", file=sys.stderr)
    return out


def origine(risultati: dict) -> list:
    """Le porte presenti in quasi tutti i percorsi sono quelle da cui parte la sonda."""
    visti = [r["porte"] for r in risultati.values() if r["visto"] and r["porte"]]
    if len(visti) < 4:
        return []
    cnt: dict = {}
    for porte in visti:
        for p in {tuple(x) for x in porte}:
            cnt[p] = cnt.get(p, 0) + 1
    return [list(p) for p, c in cnt.items() if c >= 0.8 * len(visti)]


def foglie(risultati: dict, orig: list) -> None:
    """Per ogni dispositivo la porta (o le porte) meno comuni del suo percorso: quella a cui e' attaccato davvero.
    shortcut: con un solo dispositivo per ramo la porta di uplink pesa come la foglia; si rifa' con piu' bersagli."""
    freq: dict = {}
    for r in risultati.values():
        for p in {tuple(x) for x in r["porte"]} - {tuple(o) for o in orig}:
            freq[p] = freq.get(p, 0) + 1
    for r in risultati.values():
        mie = [tuple(x) for x in r["porte"] if list(x) not in orig]
        if mie:
            m = min(freq[p] for p in mie)
            r["foglia"] = [list(p) for p in mie if freq[p] == m]
        else:
            r["foglia"] = []


# ---------- riconoscimento con nmap: sistema operativo e servizi di ogni dispositivo ----------
# (ruolo, espressione cercata in "porta/prodotto/nome servizio/sistema"), in ordine di priorita'
RUOLI = (
    ("Hypervisor Proxmox VE", r"proxmox"),
    ("Mac (macOS)", r"apple|mac os|macos|darwin|\b5900/"),
    ("Host Docker", r"\b2375/|\b2376/|portainer|\b9443/"),
    ("Hypervisor libvirt/KVM", r"\b16509/|libvirt"),
    ("Home Assistant", r"home.?assistant|\b8123/"),
    ("Server di file", r"\b445/|\b2049/|samba|nfs"),
    ("Broker MQTT", r"\b1883/|mosquitto"),
    ("Stampante", r"\b9100/|\b631/|printer|jetdirect"),
    ("Server web", r"\b(80|443|8080|8443|3000)/|http"),
)


def ruolo_da(os_nome: str, servizi: list) -> str:
    testo = (os_nome + " " + " ".join(f"{x['porta']}/{x['nome']}/{x['prodotto']}/{x['info']}" for x in servizi)).lower()
    return next((r for r, rx in RUOLI if re.search(rx, testo)), "")


def leggi_nmap(xml: str) -> dict:
    """{ip: {"os": str, "servizi": [...], "ruolo": str}} dall'XML di nmap."""
    import xml.etree.ElementTree as ET
    out = {}
    for h in ET.fromstring(xml).iter("host"):
        ip = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") == "ipv4"), None)
        if not ip:
            continue
        servizi = []
        for p in h.iter("port"):
            if p.find("state") is not None and p.find("state").get("state") == "open":
                sv = p.find("service") if p.find("service") is not None else ET.Element("service")
                servizi.append({"porta": int(p.get("portid")), "nome": sv.get("name", ""), "prodotto": sv.get("product", ""),
                                "versione": sv.get("version", ""), "info": sv.get("extrainfo", ""), "sistema": sv.get("ostype", "")})
        # il banner dei servizi (es. "OpenSSH ... Ubuntu Linux") e' piu' preciso dell'impronta TCP/IP, che da' solo un intervallo di kernel
        os_nome = next((x["info"].split(";")[0] for x in servizi if x["sistema"] and x["info"]), "")
        if not os_nome:
            best = max(h.iter("osmatch"), key=lambda o: int(o.get("accuracy", 0)), default=None)
            if best is not None and int(best.get("accuracy", 0)) >= 88:
                os_nome = best.get("name", "")
        if not os_nome:
            os_nome = next((x["sistema"] for x in servizi if x["sistema"]), "")
        out[ip] = {"os": os_nome, "servizi": servizi, "ruolo": ruolo_da(os_nome, servizi)}
    return out


PORTE_NMAP = "21-23,25,53,80,111,135,139,161,443,445,515,631,1883,2049,3000,3128,3389,5000,5001,5357,5900,7070,8000,8006,8080,8123,8443,8888,9000,9090,9100,9443,10000,16509"


def riconosci(bersagli: list, avanzamento) -> dict:
    avanzamento(0, 1, "nmap")
    ips = sorted({t["ip"] for t in bersagli if t.get("ip")})
    r = subprocess.run(["nmap", "-O", "--osscan-guess", "-sV", "--version-light", "-p", PORTE_NMAP, "-T4", "-Pn", "-oX", "-", *ips],
                       capture_output=True, text=True, timeout=1500)
    trovati = leggi_nmap(r.stdout) if r.stdout.strip() else {}
    return {"dispositivi": {t["mac"]: trovati[t["ip"]] for t in bersagli if t.get("ip") in trovati}}


def main() -> None:
    ric = DATA / "porte_richiesta.json"
    if not ric.exists():
        return
    richiesta = json.loads(ric.read_text())
    bersagli = richiesta["bersagli"]
    if richiesta.get("modo") == "nmap":
        ric.unlink()
        scrivi("porte_stato.json", {"in_corso": True, "modo": "nmap", "fatti": 0, "totale": 1})
        try:
            res = riconosci(bersagli, lambda *_: None)
            res["quando"] = datetime.now(timezone.utc).isoformat()
            scrivi("riconosciuti.json", res)
            scrivi("porte_stato.json", {"in_corso": False, "modo": "nmap", "fatti": 1, "totale": 1})
        except Exception as e:
            scrivi("porte_stato.json", {"in_corso": False, "modo": "nmap", "errore": f"{type(e).__name__}: {e}"})
            raise
        return
    bersagli.append({"mac": "internet", "ip": richiesta.get("wan") or "1.1.1.1"})   # il percorso verso Internet: serve a trovare gli switch in linea
    ric.unlink()
    scrivi("porte_stato.json", {"in_corso": True, "fatti": 0, "totale": len(bersagli)})
    try:
        res = prova(bersagli, leggi_env(), lambda i, n, ip: scrivi("porte_stato.json", {"in_corso": True, "fatti": i, "totale": n, "ip": ip}))
        res["origine"] = origine(res["dispositivi"])
        foglie(res["dispositivi"], res["origine"])
        vivi = [t for t in bersagli if t["mac"] != "internet" and res["dispositivi"].get(t["mac"], {}).get("visto")]
        res["ap"] = porte_ap(richiesta.get("ap") or [], vivi, leggi_env(), lambda i, n, ip: scrivi("porte_stato.json", {"in_corso": True, "fatti": i, "totale": n, "ip": ip}))
        res["quando"] = datetime.now(timezone.utc).isoformat()
        scrivi("porte.json", res)
        scrivi("porte_stato.json", {"in_corso": False, "fatti": len(bersagli), "totale": len(bersagli)})
    except Exception as e:
        scrivi("porte_stato.json", {"in_corso": False, "errore": f"{type(e).__name__}: {e}"})
        raise


if __name__ == "__main__":
    main()
