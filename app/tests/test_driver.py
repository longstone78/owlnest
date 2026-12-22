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
