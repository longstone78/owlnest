"""Il permesso VLAN portato agli AP da OpenWISP, con OpenWISP e AP finti."""
import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from owlnest import permesso_vlan
from owlnest.azioni import ErroreAzione

TOOLS = Path(__file__).parents[2] / "tools"
sys.path.insert(0, str(TOOLS))
import drivers  # noqa: E402


class R:
    def __init__(self, d, codice=200):
        self.d, self.status_code = d, codice

    def json(self):
        return self.d

    def raise_for_status(self):
        assert self.status_code < 400


class OW:
    def __init__(self, mgmt="192.0.2.5"):
        self.c, self.scritture, self.modelli = self, [], [{"id": "wifi", "name": "owlnest Wi-Fi", "config": {}}]
        self.d = {"organization": "org", "management_ip": mgmt, "config": {"backend": "b", "templates": ["wifi"], "context": {"a": 1}, "config": {"x": 2}}}

    async def _tutti(self, path):
        return self.modelli

    async def get(self, path):
        return R(self.d)

    async def post(self, path, json):
        self.scritture.append("crea")
        self.modelli.append({"id": "vlan", **json})
        return R(self.modelli[-1])

    async def patch(self, path, json):
        self.scritture.append("assegna")
        self.d["config"] = json["config"]
        return R(self.d)

    async def imposta_config_template(self, tid, cfg):
        self.scritture.append("aggiorna")
        next(t for t in self.modelli if t["id"] == tid)["config"] = cfg


def consegna(ow):
    asyncio.run(permesso_vlan.consegna(ow, "dev", "192.0.2.5"))


def test_consegna_una_volta_sola_e_lascia_il_resto():
    ow = OW()
    consegna(ow)
    assert ow.scritture == ["crea", "assegna"] and ow.d["config"] == {"backend": "b", "templates": ["wifi", "vlan"], "context": {"a": 1}, "config": {"x": 2}}
    consegna(ow)
    assert len(ow.scritture) == 2
    ow.modelli[-1]["config"] = {}
    consegna(ow)
    assert ow.scritture[2:] == ["aggiorna"]


def test_gestione_da_un_altra_interfaccia_non_si_tocca():
    ow = OW(mgmt="10.8.0.5")
    with pytest.raises(ErroreAzione):
        consegna(ow)
    assert not ow.scritture


def test_il_permesso_scrive_solo_la_rete():
    f = permesso_vlan.costruisci()["files"]
    assert [x["path"] for x in f] == ["/usr/share/rpcd/acl.d/owlnest-vlan.json"]
    g = json.loads(f[0]["contents"])
    assert list(g) == ["owlnest-act"] and g["owlnest-act"]["write"]["uci"] == ["network"] and list(g["owlnest-act"]["write"]["ubus"]) == ["uci"]


@pytest.fixture
def scoperta(monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location("scoperta_vlan", TOOLS / "scoperta.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    ora = [0.0]
    monkeypatch.setattr(m, "DATA", tmp_path)
    monkeypatch.setattr(m.time, "monotonic", lambda: ora[0])
    monkeypatch.setattr(m.time, "sleep", lambda s: ora.__setitem__(0, ora[0] + s))
    m.ora, m.arriva, m.fatte = ora, 60, []

    class D:
        MANIFEST = {"nome": "openwrt", "credenziali": []}
        leggi = staticmethod(lambda ip, cred: {})
        ha_permesso = staticmethod(lambda ip, cred: ora[0] >= m.arriva)

        @staticmethod
        def imposta_porta(ip, cred, porta, pvid, tagged):
            if ora[0] < m.arriva:
                raise drivers.SenzaPermesso("manca il permesso")
            m.fatte.append((ora[0], porta, pvid, tagged))
            return {"prima": {}}
    monkeypatch.setattr(drivers, "carica", lambda: [D])

    def prova(attesa):
        m.azione({"azione": {"id": "1", "tipo": "vlan_porta", "ip": "h", "porta": 2, "pvid": 1, "tagged": [15], "attesa_permesso": attesa},
                  "accessi_noti": [{"ip": "h", "tipo": "web", "driver": "openwrt"}]})
        return json.loads((tmp_path / "scoperta_azione.json").read_text())
    m.prova = prova
    return m


def test_aspetta_il_permesso_e_poi_scrive(scoperta):
    assert scoperta.prova(180)["ok"] and scoperta.fatte == [(80.0, 2, 1, [15])]   # arriva a 60, poi 20 per lasciar finire l'agente


def test_permesso_che_non_arriva_o_non_atteso(scoperta):
    scoperta.arriva = 10_000
    assert scoperta.prova(0)["errore"] == "manca il permesso" and scoperta.ora[0] == 0
    assert "riprova fra qualche minuto" in scoperta.prova(180)["errore"] and not scoperta.fatte
