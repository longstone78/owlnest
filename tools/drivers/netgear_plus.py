"""Netgear ProSAFE Plus (GS105E e simili) via NSDP: modello, nome, firmware, porte su/giu' e velocita'. Serve essere sulla stessa LAN."""
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drivers import ErroreDriver, scrivi_e_verifica   # noqa: E402
from sonda_porte import Nsdp       # noqa: E402

MANIFEST = {"nome": "netgear-plus", "descrizione": "Switch Netgear Plus (NSDP, broadcast sulla LAN)", "riconosci": r"netgear|gs10\d", "credenziali": []}
VEL = {1: "10 Mbps", 2: "10 Mbps", 3: "100 Mbps", 4: "100 Mbps", 5: "1 Gbps", 6: "10 Gbps"}


def _s(v: bytes) -> str:
    return v.split(b"\0")[0].strip().decode(errors="replace")


def leggi(ip: str, cred: dict) -> dict:
    n = Nsdp()
    trovati = {nome: (mac, i) for nome, (mac, i) in n.trova().items()}
    mac = next((m for m, i in trovati.values() if i == ip), None)
    if mac is None:
        raise ErroreDriver("lo switch non risponde a NSDP: serve stare nella sua stessa rete locale")
    r = n._chiedi(mac, [0x0001, 0x0003, 0x000D, 0x0C00])
    if not r:
        raise ErroreDriver("nessuna risposta NSDP")
    t = r[0]
    porte = [{"n": v[0], "nome": str(v[0]), "su": v[1] != 0, "velocita": VEL.get(v[1], "") if v[1] else ""} for v in t.get(0x0C00, []) if len(v) >= 2]
    motore = (n._chiedi(mac, [0x2000]) or [{}])[0].get(0x2000, [b"\0"])[0][0]   # 0 spento, 1-2 per porta, 3 802.1Q base, 4 802.1Q avanzato
    vlan, pvid = [], {}
    if motore >= 3:
        mask = lambda m: [i + 1 for i in range(8) if m & (0x80 >> i)]
        vlan = [{"id": int.from_bytes(v[:2], "big"), "nome": "", "porte": mask(v[2]), "tagged": mask(v[3])} for v in (n._chiedi(mac, [0x2800]) or [{}])[0].get(0x2800, []) if len(v) >= 4]
        pvid = {v[0]: int.from_bytes(v[1:3], "big") for v in (n._chiedi(mac, [0x3000]) or [{}])[0].get(0x3000, []) if len(v) >= 3}
    for p in porte:
        if p["n"] in pvid:
            p["pvid"] = pvid[p["n"]]
    return {"info": {"modello": _s(t.get(1, [b""])[0]), "nome": _s(t.get(3, [b""])[0]), "firmware": _s(t.get(0x0D, [b""])[0]), "mac": mac.hex(":"),
                     **({} if motore >= 3 else {"nota_vlan": "le VLAN 802.1Q sono spente su questo switch"})},
            "porte": porte, "vlan": vlan, "vlan_per_porta": motore >= 3, "scrive_vlan": motore >= 3 and len(porte) <= 8}


def _maschera(porte) -> bytes:
    return bytes([sum(0x80 >> (p - 1) for p in porte)])


def imposta_porta(ip: str, cred: dict, porta: int, pvid: int, tagged: list) -> dict:
    """VLAN 802.1Q di una porta (serve il motore 802.1Q gia' acceso). La password va inviata in XOR con la chiave dei Netgear Plus. Lo switch non ha un ripristino suo: se la rilettura non conferma si riscrive lo stato di prima (scrivi_e_verifica)."""
    if not cred.get("password"):
        raise ErroreDriver("manca la password dello switch")
    nsdp = Nsdp()
    mac = next((m for m, i in nsdp.trova().values() if i == ip), None)
    if mac is None:
        raise ErroreDriver("lo switch non risponde a NSDP: serve stare nella sua stessa rete locale")
    if (nsdp._chiedi(mac, [0x2000]) or [{}])[0].get(0x2000, [b"\0"])[0][0] < 3:
        raise ErroreDriver("le VLAN 802.1Q sono spente su questo switch: accenderle cambia tutto lo switch, da fare dalla sua pagina")
    def leggi_stato():
        v = (nsdp._chiedi(mac, [0x2800]) or [{}])[0].get(0x2800, [])
        p = (nsdp._chiedi(mac, [0x3000]) or [{}])[0].get(0x3000, [])
        mask = lambda m: {i + 1 for i in range(8) if m & (0x80 >> i)}
        if not v or not p:   # risposta UDP persa: preso per "nessuna VLAN" farebbe togliere le altre porte dalle VLAN
            raise ErroreDriver("lo switch non ha risposto alla lettura delle VLAN")
        return ({int.from_bytes(x[:2], "big"): {"porte": mask(x[2]), "tagged": mask(x[3])} for x in v if len(x) >= 4},
                {x[0]: int.from_bytes(x[1:3], "big") for x in p if len(x) >= 3})
    vlan, pv = leggi_stato()
    n_porte = len(pv)
    if n_porte > 8:
        raise ErroreDriver("si scrivono solo gli switch Netgear Plus fino a 8 porte")
    if not 1 <= porta <= n_porte:
        raise ErroreDriver(f"questo switch ha le porte da 1 a {n_porte}")
    chiave = b"NtgrSmartSwitchRock"
    pw = bytes(c ^ chiave[i] for i, c in enumerate(cred["password"].encode()))

    def applica(cambiate, nuovi_pvid):
        voci = lambda d: [(0x2800, v.to_bytes(2, "big") + _maschera(c["porte"]) + _maschera(c["tagged"])) for v, c in d.items()]
        aggiunte = {v: c for v, c in cambiate.items() if porta in c["porte"]}   # prima si entra nelle VLAN nuove, poi si cambia il PVID, poi si esce dalle vecchie
        tolte = {v: c for v, c in cambiate.items() if v not in aggiunte}
        tlvs = [(0x000A, pw), *voci(aggiunte), *[(0x3000, bytes([p]) + v.to_bytes(2, "big")) for p, v in nuovi_pvid.items()], *voci(tolte)]
        r = nsdp._chiedi(mac, tlvs, op=3, dest=ip)   # le scritture si fanno in unicast: in broadcast lo switch non risponde
        if not r:
            raise TimeoutError("lo switch non ha risposto alla scrittura")   # non e' un rifiuto: la modifica puo' essere passata
        if r[0].get("esito", [b"\0\0"])[0] != b"\0\0":
            raise ErroreDriver("lo switch ha rifiutato la modifica (password sbagliata?)")

    scrivi_e_verifica(vlan, pv, porta, pvid, tagged, applica, leggi_stato)
    return {"prima": {"vlan": {v: {"porte": sorted(x["porte"]), "tagged": sorted(x["tagged"])} for v, x in vlan.items()}, "pvid": pv}}
