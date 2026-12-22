"""Netgear ProSAFE Plus (GS105E e simili) via NSDP: modello, nome, firmware, porte su/giu' e velocita'. Serve essere sulla stessa LAN."""
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drivers import ErroreDriver   # noqa: E402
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
    return {"info": {"modello": _s(t.get(1, [b""])[0]), "nome": _s(t.get(3, [b""])[0]), "firmware": _s(t.get(0x0D, [b""])[0]), "mac": mac.hex(":")}, "porte": porte}
