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


def test_porte_degli_ap(monkeypatch):
    """L'AP conta solo cio' che arriva a lui: si muove la porta da cui entra la risposta del bersaglio."""
    import sys
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2] / "tools"))
    from drivers import openwrt
    dove, cont = {"198.51.100.5": "lan1", "198.51.100.6": "lan2"}, {"lan1": 0, "lan2": 0, "lan3": 0}

    def ubus(sid, ogg, metodo, args=None):
        dev = {k: {"devtype": "dsa", "carrier": k != "lan3", "statistics": {"rx_bytes": v}} for k, v in cont.items()}
        return {**dev, "br-lan": {"bridge-members": ["lan1", "lan2", "lan3"]}}

    def manda(mitt, dest, quanti, pausa):
        if dest in dove:
            cont[dove[dest]] += quanti * 1400
    monkeypatch.setattr(openwrt, "_ubus_di", lambda ip: ubus)
    monkeypatch.setattr(openwrt, "_entra", lambda u, c: "s")
    b = [{"mac": f"m{i}", "ip": f"198.51.100.{i}"} for i in (5, 6, 7, 9)]
    r = sonda.porte_ap([{"nome": "A", "ip": "198.51.100.9"}], b, {}, lambda *a: None, manda, lambda s: None)
    assert r == {"A": {"ip": "198.51.100.9", "su": ["lan1", "lan2"], "porte": {"m5": "lan1", "m6": "lan2"}}}
    dove["198.51.100.7"] = "lan2"; cont.pop("lan1")
    assert sonda.porte_ap([{"nome": "A", "ip": "198.51.100.9"}], b, {}, lambda *a: None, manda, lambda s: None) == {}   # un cavo solo
    assert sonda.porta_mossa([{"a": 100, "b": 90}, {"a": 95, "b": 2}], 100) == "a" and sonda.porta_mossa([{"a": 100, "b": 90}] * 2, 100) == ""


def test_verso_del_traffico_e_tabelle():
    a, b = {1: (0, 0), 2: (0, 0), 5: (0, 50)}, {1: (5, 100), 2: (0, 3), 5: (100, 60)}
    assert sonda.mosse(a, b, {1: (5, 0)}, 1.0, 100) == ({5}, {1})
    N = None
    m = {"aa:1": {"s": (5, 1), "t": (N, N)}, "aa:2": {"s": (N, N), "t": (N, N)}, "aa:3": {"s": (5, 3), "t": (N, N)},
         "aa:t": {"s": (N, N), "t": (1, N)}, "aa:4": {"t": (N, N)}}   # aa:4: misura dubbia su s, non si inventa
    t = sonda.tabelle(m, ["s", "t", "muto"])
    assert t["s"] == {"sonda": 5, "mac": {"aa:1": 1, "aa:2": 5, "aa:3": 3, "aa:t": 5}}
    assert t["t"]["sonda"] == 1 and "aa:t" not in t["t"]["mac"] and t["t"]["mac"]["aa:4"] == 1 and "muto" not in t


def test_tabelle_con_bersaglio_in_altra_vlan():
    m = {"aa:1": {"s": (1, 2)}, "aa:v": {"s": (1, 4)}, "aa:w": {"s": (None, None)}}
    assert sonda.tabelle(m, ["s"], {"aa:v", "aa:w"})["s"]["mac"] == {"aa:1": 2, "aa:v": 4}   # aa:w: nessun passaggio non dice dove sta


def test_uno_switch_tolto_non_ferma_la_ricerca(monkeypatch):
    class Assente:
        def __init__(self, *a): pass
        def accedi(self): raise OSError("timed out")
        def esci(self): raise AssertionError("mai entrato")

    class Ns:
        def trova(self): return {"sala": (b"m", "198.51.100.3")}
        def contatori(self, mac): return {1: (0, 0), 2: (0, 0)}
    env = {"SWITCH_ZYXEL_URL": "http://198.51.100.8", "SWITCH_ZYXEL_PASSWORD": "x"}
    monkeypatch.setattr(sonda, "Zyxel", Assente)
    monkeypatch.setattr(sonda, "Nsdp", Ns)
    monkeypatch.setattr(sonda.time, "sleep", lambda s: None)
    monkeypatch.setattr(sonda, "risponde", lambda ip: False)
    monkeypatch.setattr(sonda, "in_rete", lambda ip: True)
    r = sonda.prova([{"mac": "02:00:00:00:00:01", "ip": "198.51.100.9"}], env, lambda *a: None)
    assert list(r["switch"]) == ["sala"] and r["assenti"] == ["198.51.100.8"] and r["dispositivi"]["02:00:00:00:00:01"]["visto"] is False
