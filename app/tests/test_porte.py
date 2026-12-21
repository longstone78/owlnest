import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("sonda", Path(__file__).parents[2] / "tools" / "sonda_porte.py")
sonda = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sonda)


def test_foglie_sceglie_la_porta_meno_comune():
    r = {m: {"visto": True, "porte": p} for m, p in {
        "a": [["m", 4], ["m", 5]], "b": [["m", 4], ["m", 3]], "c": [["m", 4], ["m", 3]], "d": [["m", 4], ["m", 2]], "e": [["m", 4], ["m", 5]]}.items()}
    orig = sonda.origine(r)
    assert orig == [["m", 4]]
    sonda.foglie(r, orig)
    assert r["d"]["foglia"] == [["m", 2]] and r["a"]["foglia"] == [["m", 5]]


def test_origine_serve_almeno_quattro_percorsi():
    assert sonda.origine({"a": {"visto": True, "porte": [["m", 1]]}}) == []


XML = """<nmaprun><host><address addr="203.0.113.5" addrtype="ipv4"/><ports>
<port portid="22"><state state="open"/><service name="ssh" product="OpenSSH" extrainfo="Ubuntu Linux; protocol 2.0" ostype="Linux"/></port>
<port portid="3128"><state state="open"/><service name="http" product="Proxmox Virtual Environment REST API"/></port>
<port portid="25"><state state="closed"/></port></ports></host>
<host><address addr="203.0.113.6" addrtype="ipv4"/><ports><port portid="5900"><state state="open"/><service name="vnc"/></port></ports>
<os><osmatch name="Apple macOS 14" accuracy="95"/><osmatch name="Linux 5" accuracy="60"/></os></host></nmaprun>"""


def test_leggi_nmap():
    r = sonda.leggi_nmap(XML)
    assert r["203.0.113.5"]["os"] == "Ubuntu Linux" and r["203.0.113.5"]["ruolo"] == "Hypervisor Proxmox VE"
    assert [x["porta"] for x in r["203.0.113.5"]["servizi"]] == [22, 3128]
    assert r["203.0.113.6"]["os"] == "Apple macOS 14" and r["203.0.113.6"]["ruolo"] == "Mac (macOS)"
