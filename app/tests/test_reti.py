import asyncio

import pytest

from owlnest import reti
from owlnest.azioni import ErroreAzione


def test_nomi_entro_15_e_lettura():
    c = reti.costruisci("Ospiti", "password123", 4094, True)
    nomi = [i["name"] for i in c["interfaces"]]
    assert all(len("br-" + nomi[0]) <= 15 and len(n) <= 15 for n in nomi) and len(set(nomi)) == 3
    assert reti.leggi({"id": "x", "config": c}) == {"id": "x", "ssid": "Ospiti", "vlan": 4094, "isola": True,
                                                  "nascosta": False, "sicurezza": "wpa2", "banda": ""}


@pytest.mark.parametrize("v", [1, 4095, "x", None])
def test_vlan_non_valida(v):
    with pytest.raises(ErroreAzione):
        reti.valida_vlan(v)


class _R:
    status_code, text = 200, ""

    def __init__(self, j):
        self.j = j

    def json(self):
        return self.j

    def raise_for_status(self):
        pass


class _OW:
    def __init__(self, risposta=None):
        self.c, self.mandato, self.risposta = self, None, risposta

    async def get(self, path):
        return _R({"config": {"backend": "b", "templates": ["gruppo"], "context": {}, "config": {}}})

    async def patch(self, path, json):
        self.mandato = json["config"]["templates"]
        return _R({"config": {"templates": self.risposta or self.mandato}})


def test_assegna_non_toglie_gli_altri_template():
    ow = _OW()
    asyncio.run(reti.assegna(ow, "d", "rete", True))
    assert ow.mandato == ["gruppo", "rete"]


def test_assegna_si_ferma_se_openwisp_cambia_la_lista():
    with pytest.raises(ErroreAzione):
        asyncio.run(reti.assegna(_OW(risposta=["rete"]), "d", "rete", True))


def test_api_reti_e_assegnazione(monkeypatch):
    from owlnest import main

    class OW:
        async def gruppo(self, nome):
            return {"id": "g", "organization": "o", "templates": [], "context": {main.K_ssid: "Casa"}}

        async def template_id(self, nome):
            return None

    async def elenco(ow):
        return [{"id": "r", "config": reti.costruisci("Ospiti", "password123", 30, True)}]

    async def templates_di(ow, d):
        return {}, ["r"]

    monkeypatch.setattr(main, "utente", lambda r: "u")
    monkeypatch.setitem(main.ctx, "ow", OW())
    monkeypatch.setitem(main.ctx, "reg", type("R", (), {"note_vlan": lambda self: {}})())
    monkeypatch.setitem(main.stato, "ap", {"ap1": {}})
    monkeypatch.setitem(main.stato, "openwisp", [{"nome": "ap1", "id": "d", "mac": "", "ip": "", "config": "applied", "gruppo": "g"}])
    monkeypatch.setattr(reti, "elenco", elenco)
    monkeypatch.setattr(reti, "templates_di", templates_di)
    r = asyncio.run(main.api_reti(None))
    assert r["ap"][0]["reti"] == ["r"] and r["fisse"] == [{"ssid": "Casa", "tipo": "casa", "ap": ["ap1"]},
                                                     {"ssid": None, "tipo": "ospiti", "ap": [], "attiva": False}]
    assert "password123" not in str(r)


def test_errore_di_openwisp_non_mostra_la_password(monkeypatch):
    class OW:
        def __init__(self):
            self.c = self

        async def post(self, path, json):
            r = _R({})
            r.status_code, r.text = 400, "invalid {'key': 'segretissima1'}"
            return r

    async def elenco(ow):
        return []

    monkeypatch.setattr(reti, "elenco", elenco)
    with pytest.raises(ErroreAzione) as e:
        asyncio.run(reti.salva(OW(), {"ssid": "x", "vlan": 30, "chiave": "segretissima1"}, "o", None))
    assert "segretissima1" not in str(e.value) and "***" in str(e.value)
