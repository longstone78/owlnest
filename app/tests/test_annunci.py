import importlib.util
import json
import struct
from pathlib import Path

from owlnest import nomi
from owlnest.merge import unisci_dispositivi
from test_nomi import PC, client  # noqa: F401

spec = importlib.util.spec_from_file_location("ascolta_annunci", Path(__file__).parents[2] / "tools" / "ascolta_annunci.py")
aa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aa)
MAC = "02:00:00:00:00:44"
MB = bytes.fromhex(MAC.replace(":", ""))


def nome(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"


def rec(n, t, dati):
    return nome(n) + struct.pack(">HHIH", t, 1, 120, len(dati)) + dati


def mdns(*recs, flag=0x8400):
    return struct.pack(">6H", 0, flag, 0, len(recs), 0, 0) + b"".join(recs)


def frame(dati, porta=5353, vlan=False):
    udp = struct.pack(">4H", porta, porta, 8 + len(dati), 0) + dati
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 1, 17, 0, bytes([198, 51, 100, 44]), bytes([224, 0, 0, 251])) + udp
    return b"\x01\0\x5e\0\0\xfb" + MB + (b"\x81\0\0\x0a" if vlan else b"") + b"\x08\0" + ip


def bpf(prog, f):
    """Esegue il filtro come fa il kernel (solo le istruzioni usate)."""
    a = x = i = 0
    while True:
        c, jt, jf, k = prog[i]
        i += 1
        if c == 0x28: a = int.from_bytes(f[k:k + 2], "big")
        elif c == 0x30: a = f[k]
        elif c == 0xb1: x = (f[k] & 15) * 4
        elif c == 0x48: a = int.from_bytes(f[x + k:x + k + 2], "big")
        elif c == 0x15: i += jt if a == k else jf
        elif c == 0x06: return k


def test_ascolto_mdns_e_dhcp():
    d = mdns(rec("telefono-di-prova.local", 1, bytes([198, 51, 100, 44])), rec("altro.local", 1, bytes([198, 51, 100, 9])))
    for v in (False, True):
        a = aa.leggi_frame(frame(d, vlan=v))
        assert a["mac"] == MAC and a["mdns"] == {"telefono-di-prova"} and a["ip"] == "198.51.100.44"   # non il nome di un altro
        assert bpf(aa.filtro(), frame(d, vlan=v)) and bpf(aa.filtro(), frame(d, 67, v)) and not bpf(aa.filtro(), frame(d, 443, v))
    assert aa.leggi_frame(frame(mdns(flag=0))) is None and aa.leggi_frame(frame(b"\xff" * 40)) is None
    dhcp = b"\x01\x01\x06\0" + b"\0" * 24 + MB + b"\0" * 202 + b"\x63\x82\x53\x63" + b"\x35\x01\x03\x0c\x05tvsud\xff"
    assert aa.leggi_frame(frame(dhcp, 67)) == {"mac": MAC, "ip": "", "mdns": set(), "istanze": set(), "dhcp": "tvsud"}


def test_ascolto_si_accumula_e_si_pulisce():
    t = {}
    a = {"mac": MAC, "ip": "", "mdns": set(), "istanze": set(), "dhcp": "uno"}
    assert aa.aggiungi(t, a, 1000) and not aa.aggiungi(t, a, 1001)
    assert aa.aggiungi(t, {**a, "dhcp": "", "mdns": {"due"}}, 1002) and t[MAC]["dhcp"] == "uno"
    assert aa.pulisci(t, 1002) and not aa.pulisci(t, 1002 + 91 * 86400)


def test_domanda_nella_vlan():
    f = aa.domanda(MB, 10, "_http._tcp.local")
    assert f[12:16] == b"\x81\x00\x00\x0a" and f[30:32] == b"\xa9\xfe" and aa.somma_ip(f[18:38]) == 0 and bpf(aa.filtro(), f)
    assert aa.domanda(MB, 0, "a.local")[12:14] == b"\x08\x00" and aa.leggi_frame(f) is None   # la propria domanda non e' un nome
    assert aa.leggi_vlan('[{"tag": 10}, {"tag": 0}]') == [10] and aa.leggi_vlan("") == []


def test_due_nomi_a_turno_non_si_rincorrono():
    t = {}
    for n in ("uno", "due", "uno", "due"):
        aa.aggiungi(t, {"mac": MAC, "ip": "", "mdns": {n}, "istanze": set(), "dhcp": ""}, 1000)
    assert t[MAC]["mdns"] == ["due", "uno"]


def test_scoperta_nelle_vlan_mappate(client, tmp_path, monkeypatch):  # noqa: F811
    from owlnest import main
    monkeypatch.setitem(main.stato, "opnsense", {"interfacce": [
        {"identifier": "lan", "addr4": "198.51.100.1/24", "vlan_tag": None}, {"identifier": "opt1", "description": "OSPITI", "addr4": "203.0.113.1/24", "vlan_tag": "10"},
        {"identifier": "opt2", "addr4": None, "vlan_tag": "20"}]})
    main._scrivi_vlan()
    assert json.loads((tmp_path / "vlan.json").read_text()) == [{"tag": 10, "nome": "OSPITI", "rete": "203.0.113.0/24"}]
    assert client.post("/api/scoperta/avvia", json={}).status_code == 200
    assert json.loads((tmp_path / "scoperta_richiesta.json").read_text())["vlan"] == ["203.0.113.0/24"]
    (tmp_path / "scoperta.json").write_text(json.dumps({"host": {"203.0.113.9": {"mac": ""}}}))
    main.stato["dispositivi_opn"]["arp"].append({"mac": MAC, "ip": "203.0.113.9", "intf_description": "OSPITI", "expired": False})
    assert main._scoperta()["host"]["203.0.113.9"]["mac"] == MAC


def test_nome_annunciato_scarta_i_codici():
    assert nomi.annunciato({"mdns": {"nomi": ["3061fa4aa5854036acabb5dffa5788d5", "02F48C1C1E490000", "Casa"]}}) == "Casa"
    assert nomi.annunciato({"mdns": {"host": ["salotto"], "nomi": ["Aaa", "salotto"]}}) == "salotto"
    assert nomi.annunciato({"mdns": {"nomi": ["pi [02:00:00:00:00:01]"]}}) == "pi"
    assert nomi.annunciato({"ssdp": {"friendlyName": "TV"}}) == "TV" and nomi.annunciato({}) == ""


def test_annuncio_al_posto_del_mac():
    ann = nomi.annunci({"host": {"198.51.100.44": {"mac": MAC, "mdns": {"nomi": ["vecchio"]}}}}, [{MAC: {"mdns": ["nuovo"], "visto": 5}}, None])
    arp = [{"mac": m, "ip": ip, "intf_description": "LAN", "manufacturer": "Ditta"} for m, ip in ((MAC, "198.51.100.44"), (PC, "198.51.100.9"))]
    d = {x["mac"]: x for x in unisci_dispositivi(leases=[{"hwaddr": PC, "hostname": "pc"}], static_hosts=[], arp=arp, discovery=[], wifi_clients=[],
                                                 annunci={**ann, PC: "PC-Annunciato"})}
    assert d[MAC]["nome"] == d[MAC]["nome_annunciato"] == "nuovo"
    assert (d[PC]["nome"], d[PC]["nome_annunciato"]) == ("pc", "PC-Annunciato")   # il nome dato in rete resta


def test_rinominato_tiene_il_nome_annunciato(client, tmp_path):  # noqa: F811
    from owlnest import main
    (tmp_path / "annunci-nodo.json").write_text(json.dumps({MAC: {"mdns": ["telefono-di-prova"], "ip": "", "visto": 1}}))
    main.stato["dispositivi_opn"]["arp"].append({"mac": MAC, "ip": "198.51.100.44", "intf_description": "LAN", "expired": False})

    def leggi():
        x = next(x for x in client.get("/api/stato").json()["dispositivi"] if x["mac"] == MAC)
        n = next(n for n in client.get("/api/mappa").json()["nodi"] if n.get("mac") == MAC)
        return x["nome"], x["nome_annunciato"], n["nome"], n["nome_annunciato"]
    assert leggi() == ("telefono-di-prova",) * 4
    assert client.post("/api/nome-vista", json={"chiave": MAC, "nome": "Mio"}).status_code == 200
    assert leggi() == ("Mio", "telefono-di-prova", "Mio", "telefono-di-prova")
