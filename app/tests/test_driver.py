import importlib.util
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).parents[2] / "tools"
sys.path.insert(0, str(TOOLS))
import drivers  # noqa: E402


def finto(nome="x", riconosci="acme", risultato=None, errore=None):
    class M:
        MANIFEST = {"nome": nome, "riconosci": riconosci, "credenziali": ["password"]}

        @staticmethod
        def leggi(ip, cred):
            if errore:
                raise errore
            return risultato
    return M


def test_i_driver_veri_si_caricano_e_si_riconoscono():
    d = drivers.carica()
    assert {m.MANIFEST["nome"] for m in d} >= {"zyxel-xgs", "netgear-plus", "opnsense", "openwrt"}
    assert drivers.scegli("Zyxel XGS1250-12 switch", d).MANIFEST["nome"] == "zyxel-xgs"
    assert drivers.scegli("qualcosa", d, "opnsense").MANIFEST["nome"] == "opnsense"
    assert drivers.scegli("sconosciuto", d) is None


def test_valida_normalizza_e_scarta_il_resto():
    r = drivers.valida({"info": {"modello": "M" * 500}, "porte": [{"n": "1", "su": 1, "velocita": "1 Gbps", "pvid": "10", "extra": "x"}],
                        "fdb": [{"mac": "AA:BB:CC:00:00:01", "porta": "1", "vlan": "10"}, {"mac": "non-un-mac", "porta": "2"}],
                        "password": "segreto"})
    assert len(r["info"]["modello"]) == 200 and r["porte"] == [{"n": 1, "nome": "1", "su": True, "velocita": "1 Gbps", "pvid": 10}]
    assert r["fdb"] == [{"mac": "aa:bb:cc:00:00:01", "porta": "1", "vlan": 10}] and "password" not in r
    with pytest.raises(drivers.ErroreDriver):
        drivers.valida({"porte": [{"su": True}]})
    with pytest.raises(drivers.ErroreDriver):
        drivers.valida("testo")


def test_esegui_non_si_fida_del_driver():
    assert drivers.esegui(finto(risultato={}), "x", {})["errore"] == "mancano: password"
    assert drivers.esegui(finto(risultato={"porte": []}), "x", {"password": "p"})["ok"]
    assert drivers.esegui(finto(errore=drivers.ErroreDriver("password rifiutata")), "x", {"password": "p"}) == {"ok": False, "errore": "password rifiutata"}
    r = drivers.esegui(finto(errore=KeyError("k")), "x", {"password": "p"})
    assert not r["ok"] and "KeyError" in r["errore"]
    assert not drivers.esegui(finto(risultato="no"), "x", {"password": "p"})["ok"]


def test_piano_porta_sposta_una_porta_di_vlan():
    v = {1: {"porte": {1, 2, 3}, "tagged": set()}}
    cambiate, pvid = drivers.piano_porta(v, {1: 1, 2: 1, 3: 1}, 2, 10, [20])
    assert cambiate == {1: {"porte": {1, 3}, "tagged": set()}, 10: {"porte": {2}, "tagged": set()}, 20: {"porte": {2}, "tagged": {2}}} and pvid == {2: 10}
    assert drivers.piano_porta(v, {2: 1}, 2, 1, []) == ({}, {})   # niente da cambiare
    with pytest.raises(drivers.ErroreDriver):
        drivers.piano_porta(v, {}, 2, 5000, [])


def test_openwrt_modello_vlan():
    m = next(x for x in drivers.carica() if x.MANIFEST["nome"] == "openwrt")
    dev = {f"lan{i}": {"devtype": "dsa"} for i in range(1, 5)}
    rete = {"a": {".type": "device", "type": "bridge", "name": "br-lan", "ports": ["lan1", "lan2", "lan3", "lan4"]}}
    r = m._modello_vlan(rete, dev)
    assert not r["filtra"] and r["vlan"][1]["porte"] == {1, 2, 3, 4} and r["motivo"] == ""
    rete["b"] = {".type": "bridge-vlan", "device": "br-lan", "vlan": "10", "ports": ["lan2:u*", "lan1:t"]}
    r = m._modello_vlan(rete, dev)
    assert r["filtra"] and r["vlan"][10] == {"porte": {1, 2}, "tagged": {1}} and r["pvid"][2] == 10
    rete["c"] = {".type": "device", "type": "bridge", "name": "br-x", "ports": ["lan1.20"]}
    assert "sottointerfacce" in m._modello_vlan(rete, dev)["motivo"]
