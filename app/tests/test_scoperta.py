import importlib.util
import struct
from pathlib import Path

spec = importlib.util.spec_from_file_location("scoperta", Path(__file__).parents[2] / "tools" / "scoperta.py")
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)


def risposta(rid, vbs):
    """Una risposta SNMP v2c costruita a mano, come la manderebbe uno switch."""
    vb = b"".join(sc._tlv(0x30, sc._oid(o) + v) for o, v in vbs)
    pdu = sc._int(rid) + sc._int(0) + sc._int(0) + sc._tlv(0x30, vb)
    return sc._tlv(0x30, sc._int(1) + sc._tlv(4, b"public") + sc._tlv(0xA2, pdu))


def test_snmp_roundtrip():
    r = sc.snmp_risposta(risposta(77, [("1.3.6.1.2.1.1.1.0", sc._tlv(4, b"Switch 12 porte")), ("1.3.6.1.2.1.31.1.1.1.1.130", sc._int(5)),
                                       ("1.3.6.1.2.1.1.3.0", sc._tlv(0x43, b"\x01\x00"))]), 77)
    assert r[0] == ("1.3.6.1.2.1.1.1.0", b"Switch 12 porte", False)
    assert r[1][0] == "1.3.6.1.2.1.31.1.1.1.1.130" and r[1][1] == 5 and r[2][1] == 256
    assert sc.snmp_risposta(risposta(77, []), 78) is None   # un'altra richiesta


def test_snmp_oid_grandi():
    assert sc._oid_str(sc._oid("1.3.6.1.4.1.8072.3.2.10")[2:]) == "1.3.6.1.4.1.8072.3.2.10"


def test_snmp_richiesta_si_rilegge():
    d = sc.snmp_richiesta(5, "public", "1.3.6.1.2.1.1", 0xA5, 8)
    _, corpo, _ = sc._leggi(d, 0)
    t, pdu = sc._figli(corpo)[2]
    assert t == 0xA5 and sc._figli(pdu)[2][1] == b"\x08"


def test_lldp():
    def tlv(t, v):
        return struct.pack(">H", (t << 9) | len(v)) + v
    f = (bytes.fromhex("0180c200000e") + bytes.fromhex("aabbccddeeff") + b"\x88\xcc" + tlv(1, b"\x04" + bytes.fromhex("112233445566"))
         + tlv(2, b"\x05" + b"Gi1/0/5") + tlv(3, b"\x00\x78") + tlv(5, b"sw-core") + tlv(8, bytes([5, 1, 192, 0, 2, 7, 1, 0, 0, 0, 1, 0])) + tlv(0, b""))
    r = sc.lldp_leggi(f)
    assert r["chassis"] == "11:22:33:44:55:66" and r["porta"] == "Gi1/0/5" and r["nome"] == "sw-core" and r["ip"] == "192.0.2.7"


def test_cdp():
    tl = lambda t, v: struct.pack(">HH", t, len(v) + 4) + v
    f = bytes.fromhex("01000ccccccc") + bytes.fromhex("aabbccddeeff") + b"\x00\x40" + bytes.fromhex("aaaa0300000c2000") + b"\x02\xb4\x00\x00" + tl(1, b"core-1") + tl(3, b"Fa0/1")
    assert sc.cdp_leggi(f)["nome"] == "core-1" and sc.cdp_leggi(f)["porta"] == "Fa0/1"


def test_dns_con_compressione():
    q = sc.dns_domanda("_ipp._tcp.local")
    n = b"\x04_ipp\x04_tcp\x05local\x00"
    ptr = struct.pack(">HHIH", 12, 1, 120, 9) + b"\x06stampa\xc0\x0c"
    d = struct.pack(">6H", 0, 0x8400, 0, 1, 0, 0) + n + ptr
    assert sc.dns_leggi(d)[0][0] == "_ipp._tcp.local" and sc.dns_leggi(d)[0][2] == "stampa._ipp._tcp.local"
    assert len(q) > 12


def test_tabelle_mac():
    linux = "aa:bb:cc:00:00:01 dev eth1 vlan 20 master br0\n33:33:00:00:00:01 dev eth1 self permanent\naa:bb:cc:00:00:02 dev eth2 master br0 permanent\n"
    assert sc.tabella_mac(linux) == [{"mac": "aa:bb:cc:00:00:01", "porta": "eth1", "vlan": 20}]
    cisco = "Vlan    Mac Address       Type        Ports\n  10    aabb.cc00.0003  DYNAMIC     Gi1/0/5\n"
    assert sc.tabella_mac(cisco) == [{"mac": "aa:bb:cc:00:00:03", "porta": "Gi1/0/5", "vlan": 10}]
    hp = "aabbcc-000004   7      30     Dynamic\n"
    assert sc.tabella_mac(hp)[0]["mac"] == "aa:bb:cc:00:00:04"


def test_vlan_linux_e_vicini():
    v = sc.vlan_linux("port    vlan-id\neth0    1 PVID Egress Untagged\n        20\neth1    30 PVID Egress Untagged\n")
    assert v["eth0"] == [1, 20] and v["pvid"] == {"eth0": 1, "eth1": 30}
    assert sc.vicini_ip("192.0.2.5 dev br0 lladdr aa:bb:cc:00:00:05 REACHABLE\n") == [{"ip": "192.0.2.5", "porta": "br0", "mac": "aa:bb:cc:00:00:05"}]


def test_blocchi_a_24():
    assert sc.blocchi(["10.0.0.0/22", "192.0.2.0/25"]) == ["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24", "192.0.2.0/25"]


def test_classifica_e_da_analizzare():
    sw = sc.classifica({"produttore": "NETGEAR", "servizi": [{"porta": 80, "nome": "http", "prodotto": ""}], "web": [{"titolo": "GS108Ev3 switch"}]})
    assert sw["tipo"] == "switch" and sw["da_analizzare"] and "web" in sw["analizzabile_con"]
    capito = sc.classifica({"produttore": "NETGEAR", "web": [{"titolo": "switch"}], "snmp": {"descr": "switch"}})
    assert capito["capito"] and not capito["da_analizzare"]
    pc = sc.classifica({"os": "Microsoft Windows 10", "servizi": [{"porta": 445, "nome": "microsoft-ds"}]})
    assert pc["tipo"] == "pc" and not pc["da_analizzare"]
    ignoto = sc.classifica({"servizi": [{"porta": 22, "nome": "ssh", "prodotto": ""}]})
    assert ignoto["tipo"] == "sconosciuto" and ignoto["da_analizzare"]


def agente_snmp(tabella):
    """Un agente SNMP finto su localhost: risponde a GETBULK con le righe che vengono dopo l'OID chiesto."""
    import socket
    import threading
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(0.3)
    stop = threading.Event()
    chiavi = sorted(tabella, key=lambda o: [int(x) for x in o.split(".")])
    chiave = lambda o: [int(x) for x in o.split(".")]

    def servi():
        while not stop.is_set():
            try:
                d, a = s.recvfrom(4096)
            except OSError:
                continue
            _, corpo, _ = sc._leggi(d, 0)
            f = sc._figli(corpo)
            _, pdu = f[2]
            g = sc._figli(pdu)
            rid = int.from_bytes(g[0][1], "big")
            oid = sc._oid_str(sc._figli(sc._figli(g[3][1])[0][1])[0][1])
            n = int.from_bytes(g[2][1], "big") or 1
            dopo = [o for o in chiavi if chiave(o) > chiave(oid)][:n]
            vb = b"".join(sc._tlv(0x30, sc._oid(o) + tabella[o]) for o in dopo) or sc._tlv(0x30, sc._oid(oid) + b"\x82\x00")
            r = sc._int(rid) + sc._int(0) + sc._int(0) + sc._tlv(0x30, vb)
            s.sendto(sc._tlv(0x30, sc._int(1) + sc._tlv(4, b"public") + sc._tlv(0xA2, r)), a)
    threading.Thread(target=servi, daemon=True).start()
    return s.getsockname()[1], stop


def test_snmp_dispositivo_con_agente_finto():
    mac = lambda m: ".".join(str(int(x, 16)) for x in m.split(":"))
    t = {"1.3.6.1.2.1.1.1.0": sc._tlv(4, b"Switch di prova"), "1.3.6.1.2.1.1.5.0": sc._tlv(4, b"sw-prova"),
         "1.3.6.1.2.1.31.1.1.1.1.1": sc._tlv(4, b"Gi1"), "1.3.6.1.2.1.31.1.1.1.1.2": sc._tlv(4, b"Gi2"),
         "1.3.6.1.2.1.17.1.4.1.2.1": sc._int(1), "1.3.6.1.2.1.17.1.4.1.2.2": sc._int(2),
         f"1.3.6.1.2.1.17.7.1.2.2.1.2.30.{mac('aa:bb:cc:00:00:01')}": sc._int(2),
         "1.3.6.1.2.1.17.7.1.4.3.1.1.30": sc._tlv(4, b"ospiti"), "1.3.6.1.2.1.17.7.1.4.5.1.1.2": sc._tlv(0x42, b"\x1e"),
         "1.0.8802.1.1.2.1.4.1.1.9.0.1.1": sc._tlv(4, b"core"), "1.0.8802.1.1.2.1.4.1.1.7.0.1.1": sc._tlv(4, b"Gi24")}
    porta, stop = agente_snmp(t)
    d = sc.snmp_dispositivo("127.0.0.1", "public", porta)
    stop.set()
    assert d["nome"] == "sw-prova" and d["interfacce"] == {"1": "Gi1", "2": "Gi2"}
    assert d["fdb"] == [{"mac": "aa:bb:cc:00:00:01", "porta": "Gi2", "vlan": 30}]
    assert d["vlan"] == [{"id": 30, "nome": "ospiti"}] and d["pvid"] == {"Gi2": 30}
    assert d["lldp"] == [{"porta_locale": "Gi1", "nome": "core", "porta": "Gi24"}]


def test_ospite_proxmox_non_e_un_hypervisor():
    ospite = sc.classifica({"produttore": "Proxmox Server Solutions GmbH", "servizi": [{"porta": 22, "nome": "ssh", "prodotto": "OpenSSH"}]})
    assert ospite["tipo"] != "hypervisor"
    host = sc.classifica({"servizi": [{"porta": 3128, "nome": "http", "prodotto": "Proxmox Virtual Environment REST API"}]})
    assert host["tipo"] == "hypervisor"
