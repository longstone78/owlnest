import json
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from owlnest import main
from owlnest.registro import Registro

AP, SW, HOST, VM, VM2, PC, VECCHIO = (f"02:00:00:00:00:0{i}" for i in range(1, 8))
PORTE = {"switch": {"sala": {"ip": "198.51.100.3"}}, "origine": [], "dispositivi": {}}
INV = {"host": [{"id": "pve", "nome": "pve", "ip": "198.51.100.4", "cavi": [], "guest": [
    {"id": 1, "nome": "vm-uno", "tipo": "qemu", "stato": "running", "nic": [{"nome": "net0", "mac": VM, "bridge": "b0"}, {"nome": "net1", "mac": VM2, "bridge": "b1"}]}]}]}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main.config, "db", lambda: str(tmp_path / "r.db"))
    (tmp_path / "porte.json").write_text(json.dumps(PORTE))
    (tmp_path / "inventario.json").write_text(json.dumps(INV))

    async def elenco():
        return []

    async def call(*a, **k):
        raise OSError("AP finto")

    def lease(mac, ip, nome=""):
        return {"hwaddr": mac, "address": ip, "hostname": nome}

    righe = [(AP, "198.51.100.21", "OpenWrt"), (SW, "198.51.100.3", ""), (HOST, "198.51.100.4", "pve-dhcp"), (VM, "198.51.100.5", "casa"),
             (PC, "198.51.100.9", "pc"), (VECCHIO, "198.51.100.21", "telefono")]
    opn = {"leases": [lease(*r) for r in righe], "static_hosts": [],
           "arp": [{"mac": m, "ip": ip, "intf_description": "LAN", "expired": False} for m, ip, _ in righe if m != VECCHIO]}
    for k, v in {"dispositivi_opn": opn, "discovery": [], "nomi_dns": {}, "openwisp": [], "opnsense": None,
                 "ap": {"OpenWrt-21": {"nome": "OpenWrt-21", "online": True, "clienti": [], "radio": []}}}.items():
        monkeypatch.setitem(main.stato, k, v)
    reg = Registro(tmp_path / "r.db")
    monkeypatch.setattr(main, "ctx", {"reg": reg, "vlan": SimpleNamespace(elenco=elenco),
                                      "aps": {"OpenWrt-21": SimpleNamespace(url="http://198.51.100.21/ubus", call=call, nome="OpenWrt-21")}})
    monkeypatch.setitem(main.sessioni, "s", ("admin", time.time() + 100))
    c = TestClient(main.app, base_url="https://testserver", cookies={"owlnest": "s"}, headers={"X-Owlnest": "1"})
    c.reg = reg
    return c


def nomi(c):
    """(pagina Wi-Fi/AP, {mac: nome} nell'elenco, {id: nodo} nella mappa)"""
    s = c.get("/api/stato").json()
    return s["nomi_ap"].get("OpenWrt-21", "OpenWrt-21"), {x["mac"]: x["nome"] for x in s["dispositivi"]}, {n["id"]: n for n in c.get("/api/mappa").json()["nodi"]}


def rinomina(c, chiave, nome):
    return c.post("/api/nome-vista", json={"chiave": chiave, "nome": nome}).status_code


def test_ap_stesso_nome_ovunque(client):
    ap, disp, mappa = nomi(client)
    assert ap == disp[AP] == mappa["ap:OpenWrt-21"]["nome"] == "OpenWrt-21"
    assert client.post("/api/ap/OpenWrt-21/rinomina", json={"etichetta": "AP_Sala"}).status_code == 200
    ap, disp, mappa = nomi(client)
    assert ap == disp[AP] == mappa["ap:OpenWrt-21"]["nome"] == "AP_Sala"
    assert disp[VECCHIO] == "telefono"   # spento, aveva lo stesso indirizzo: non e' l'AP


def test_ap_rinominato_dalla_mappa_o_dall_elenco(client):
    for nome, chiave in (("Uno", nomi(client)[2]["ap:OpenWrt-21"]["chiave"]), ("Due", AP), ("Tre", "198.51.100.21")):
        assert rinomina(client, chiave, nome) == 200
        ap, disp, mappa = nomi(client)
        assert ap == disp[AP] == mappa["ap:OpenWrt-21"]["nome"] == nome
    assert client.reg.nomi_vista() == {}
    assert rinomina(client, AP, "x" * 40) == 400
    assert rinomina(client, AP, "") == 200 and nomi(client)[0] == "OpenWrt-21"


def test_switch_host_e_vm(client):
    _, disp, mappa = nomi(client)
    assert disp[SW] == mappa["sw:sala"]["nome"] == "sala"
    assert disp[HOST] == mappa["h:pve"]["nome"] == "pve"
    assert disp[VM] == mappa["g:pve:1:0"]["nome"] == mappa["g:pve:1:1"]["nome"] == "casa"   # due schede, una VM
    client.reg.imposta_nome_vista("198.51.100.3", "vecchio")   # salvato quando il MAC non era noto
    assert nomi(client)[1][SW] == "vecchio"
    assert rinomina(client, mappa["sw:sala"]["chiave"], "Switch TV") == 200 and rinomina(client, mappa["g:pve:1:1"]["chiave"], "Domotica") == 200
    _, disp, mappa = nomi(client)
    assert disp[SW] == mappa["sw:sala"]["nome"] == "Switch TV" and disp[VM] == mappa["g:pve:1:1"]["nome"] == "Domotica"
    assert rinomina(client, SW, "") == 200 and nomi(client)[2]["sw:sala"]["nome"] == "sala"   # nessun nome vecchio che ricompare


def test_dispositivo_normale(client):
    assert rinomina(client, PC, "Studio") == 200
    _, disp, mappa = nomi(client)
    assert disp[PC] == mappa[f"d:{PC}"]["nome"] == "Studio"
