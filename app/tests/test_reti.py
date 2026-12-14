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
    monkeypatch.setitem(main.stato, "ap", {"ap1": {"radio": [{"ssid": "solo-locale"}, {"ssid": "solo-locale"}]}})
    monkeypatch.setitem(main.stato, "openwisp", [{"nome": "ap1", "id": "d", "mac": "", "ip": "", "config": "applied", "gruppo": "g"}])
    monkeypatch.setattr(reti, "elenco", elenco)
    monkeypatch.setattr(reti, "templates_di", templates_di)
    r = asyncio.run(main.api_reti(None))
    assert r["ap"][0]["reti"] == ["r"] and r["fisse"] == [{"ssid": "Casa", "tipo": "casa", "ap": ["ap1"]},
                                                     {"ssid": None, "tipo": "ospiti", "ap": [], "attiva": False}]
    assert r["altre"] == [{"ssid": "solo-locale", "ap": ["ap1"]}]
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


def test_rete_senza_vlan_e_lettura_da_uci():
    cfg = reti.costruisci("Casa-2", "password123", None, False)
    assert [i["wireless"]["network"] for i in cfg["interfaces"]] == [["lan"], ["lan"]]
    assert reti.leggi({"id": "r", "config": cfg})["vlan"] is None
    sez = {"a": {"ssid": "X", "network": "lan", "encryption": "sae-mixed", "key": "password123", "device": "radio0"},
           "b": {"ssid": "X", "network": "lan", "encryption": "sae-mixed", "key": "password123", "device": "radio1"}}
    d = reti.da_uci(sez, "X")
    assert d["sicurezza"] == "wpa2/3" and d["banda"] == "" and d["chiave"] == "password123"
    for cambia in ({"network": "ospiti"}, {"encryption": "none"}, {"key": ""}):
        with pytest.raises(ErroreAzione):
            reti.da_uci({"a": {**sez["a"], **cambia}}, "X")



def test_vede_vlan_solo_se_fa_da_ponte_sulla_lan_del_router():
    from owlnest.sources import UbusAP

    def ap(dispositivo, ip):
        a = UbusAP.__new__(UbusAP)

        async def call(obj, metodo, args=None):
            if obj == "uci":
                return {"values": {"lan": {".type": "interface", "device": dispositivo}}}
            return {"interface": [{"interface": "lan", "ipv4-address": [{"address": ip}]}]}
        a.call = call
        return asyncio.run(a.vede_vlan("192.0.2.1/24"))

    assert ap("br-lan", "192.0.2.14") and not ap("br-lan", "198.51.100.1") and not ap("eth0", "192.0.2.14")


def test_endpoint_importa_e_assegna_chiamano_davvero_l_ap(monkeypatch):
    from owlnest import main

    class AP:
        async def call(self, obj, metodo, args=None):
            return {"values": {"a": {"ssid": "Locale", "network": "lan", "encryption": "psk2+ccmp", "key": "password123"}}}

        async def vede_vlan(self, rete):
            return True

    class OW:
        async def gruppo(self, nome):
            return {"organization": "o"}

        async def dispositivi(self):
            return []

    class Richiesta:
        def __init__(self, dati):
            self.dati = dati

        async def json(self):
            return self.dati

    fatti = []

    async def salva(ow, dati, org, rid, senza_vlan=False):
        fatti.append((dati["ssid"], senza_vlan))
        return "r"

    async def elenco(ow):
        return [{"id": "r", "config": reti.costruisci("Locale", "password123", None, False)}]

    async def assegna(ow, device, rid, acceso):
        fatti.append((device, acceso))

    async def esegui(request, u, azione, oggetto, dettagli, fn):
        return await fn()

    async def templates_di(ow, d):
        return {}, []

    async def niente(nome):
        return None

    monkeypatch.setattr(main, "scrittura", lambda r: "u")
    monkeypatch.setattr(main, "esegui", esegui)
    monkeypatch.setattr(main, "rete_lan", lambda: "192.0.2.1/24")
    monkeypatch.setattr(main, "_controlla_radio", niente)
    monkeypatch.setattr(reti, "salva", salva)
    monkeypatch.setattr(reti, "elenco", elenco)
    monkeypatch.setattr(reti, "assegna", assegna)
    monkeypatch.setattr(reti, "templates_di", templates_di)
    monkeypatch.setitem(main.ctx, "ow", OW())
    monkeypatch.setitem(main.ctx, "aps", {"ap1": AP(), "ap2": AP()})
    monkeypatch.setitem(main.stato, "ap", {"ap1": {"radio": [{"ssid": "Locale"}]}, "ap2": {}})
    monkeypatch.setitem(main.stato, "openwisp", [{"nome": "ap2", "id": "d2", "mac": "", "ip": "", "config": "applied", "gruppo": "g"}])
    asyncio.run(main.api_reti_importa(Richiesta({"ssid": "Locale"})))
    asyncio.run(main.api_reti_assegna("r", "d2", Richiesta({"acceso": True})))
    assert fatti == [("Locale", True), ("d2", True)]
