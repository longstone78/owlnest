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
        async def _tutti(self, path):
            return await elenco(self)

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

    class AP:
        async def call(self, obj, metodo, args=None):
            return {"values": {"radio0": {".type": "wifi-device", "band": "2g"}, "a": {"ssid": "solo-locale", "device": "radio0"}}}
    monkeypatch.setitem(main.ctx, "aps", {"ap1": AP()})
    r = asyncio.run(main.api_reti(None))
    assert r["ap"][0]["reti"] == ["r"] and r["fisse"] == [{"ssid": "Casa", "tipo": "casa", "ap": ["ap1"]},
                                                     {"ssid": None, "tipo": "ospiti", "ap": [], "attiva": False}]
    assert r["altre"] == [{"ssid": "solo-locale", "ap": {"ap1": True}}]
    assert "password123" not in str(r)


def test_accessi_password_da_template_e_da_ap():
    modello = {"id": "r", "config": reti.costruisci("Lab", "password123", 30, True)}
    acceso, spento = {"acceso": True, "fissa": False}, {"acceso": False, "fissa": False}
    sez = {"a": {"ssid": "Locale", "device": "radio0", "encryption": "psk2+ccmp", "key": "chiave-ap1", "hidden": "1"},
           "b": {"ssid": "Cieca", "device": "radio0", "encryption": "psk2"},
           "c": {"ssid": "Aperta", "device": "radio0"},
           "d": {"ssid": "Ufficio", "device": "radio0", "encryption": "wpa2", "key": "segreto-radius"},
           "e": {"ssid": "Spenta", "device": "radio0", "encryption": "psk2", "key": "password123"},
           "f": {"ssid": "Casa", "device": "radio0", "encryption": "psk2", "key": "password123"}}
    bande = {x["ssid"]: {"radio0": spento if x["ssid"] == "Spenta" else acceso} for x in sez.values()}
    ap = [{"nome": "ap1", "sezioni": sez, "assegnati": ["r"], "bande": {**bande, "Lab": {"radio0": acceso}}},
          {"nome": "ap2", "assegnati": [], "bande": {"Locale": {"radio0": acceso}},
           "sezioni": {"a": {**sez["a"], "key": "chiave-ap2"}}}]
    r = reti.accessi(ap, [modello], {"Casa"})
    assert [(v["ssid"], v["tipo"], v["chiave"], v["nascosta"], v["ap"]) for v in r] == [
        ("Aperta", "aperta", "", False, ["ap1"]), ("Cieca", "password", "", False, ["ap1"]),
        ("Lab", "password", "password123", False, ["ap1"]), ("Locale", "password", "chiave-ap1", True, ["ap1"]),
        ("Locale", "password", "chiave-ap2", True, ["ap2"]), ("Ufficio", "altro", "", False, ["ap1"])]


def test_accessi_una_password_per_vlan():
    st = {".type": "wifi-station", "iface": "multi"}
    sez = {"multi": {"ssid": "Multi", "device": "radio0", "encryption": "psk2"},
           "s20": {**st, "key": "chiave-venti", "vid": "20"}, "s10": {**st, "key": "chiave-dieci", "vid": "10"},
           "uno": {**st, "key": "solo-un-mac", "vid": "10", "mac": "aa:bb:cc:dd:ee:ff"},
           "altra": {**st, "iface": "altra", "key": "non-mia-123", "vid": "30"}}
    r = reti.accessi([{"nome": "ap1", "sezioni": sez, "assegnati": [], "bande": {"Multi": {"radio0": {"acceso": True}}}}], [], set())
    assert [(v["vlan"], v["chiave"]) for v in r] == [(10, "chiave-dieci"), (20, "chiave-venti")]


def test_api_accessi(monkeypatch):
    from owlnest import main
    modello = {"id": "r", "name": f"{reti.PREFISSO}Lab", "config": reti.costruisci("Lab", "password123", 30, True)}

    class OW:
        async def _tutti(self, path):
            return [modello]

        async def gruppo(self, nome):
            return {"id": "g", "templates": [], "context": {main.K_ssid: "Casa"}}

        async def template_id(self, nome):
            return None

    async def templates_di(ow, d):
        return {}, ["r"]

    class AP:
        async def call(self, obj, metodo, args=None):
            return {"values": {"radio0": {".type": "wifi-device"},
                               "a": {"ssid": "Locale", "device": "radio0", "encryption": "psk2", "key": "chiave-ap1"},
                               "b": {"ssid": "Cieca", "device": "radio0", "encryption": "psk2"},
                               "c": {"ssid": "Casa", "device": "radio0", "encryption": "psk2", "key": "password123"}}}

    class Spento:
        async def call(self, *a):
            raise OSError("spento")

    monkeypatch.setattr(main, "utente", lambda r: "u")
    monkeypatch.setitem(main.ctx, "ow", OW())
    monkeypatch.setitem(main.ctx, "aps", {"ap1": AP(), "ap2": Spento()})
    monkeypatch.setitem(main.stato, "ap", {"ap1": {}, "ap2": {}})
    monkeypatch.setitem(main.stato, "openwisp", [{"nome": "ap1", "id": "d", "mac": "", "ip": "", "config": "applied"}])
    monkeypatch.setattr(reti, "templates_di", templates_di)
    r = asyncio.run(main.api_reti_accessi(None))
    assert [(v["ssid"], v["chiave"], bool(v["qr"])) for v in r["reti"]] == [
        ("Cieca", "", False), ("Lab", "password123", True), ("Locale", "chiave-ap1", True)]
    assert r["non_letti"] == ["ap2"]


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


def test_spegnere_una_rete_dell_ap_non_la_cancella_e_non_tocca_il_resto():
    sez = {"r0": {"ssid": "X", "disabled": "0"}, "r1": {"ssid": "X"}, "cli": {"ssid": "X", "mode": "sta"}}
    assert reti.locali(sez, {})["X"] == {"sezioni": ["r0", "r1"], "accesa": True}
    spenta = {"config": {"wireless": [{"config_name": "wifi-iface", "config_value": n, "disabled": "1"} for n in ("r0", "r1")]}}
    assert reti.locali(sez, spenta)["X"]["accesa"] is False
    inviato = {}

    class Risposta:
        status_code = 200

        def __init__(self, d=None):
            self.d = d

        def raise_for_status(self):
            pass

        def json(self):
            return self.d

    class C:
        async def get(self, path):
            return Risposta({"config": {"backend": "b", "templates": ["t"], "config": {"wireless": [
                {"config_name": "wifi-device", "config_value": "radio0", "channel": 6}]}}})

        async def patch(self, path, json):
            inviato.update(json["config"])
            return Risposta(json)

    asyncio.run(reti.scrivi_ap(type("O", (), {"c": C()})(), "d", {"r0": "1"}))
    assert inviato["templates"] == ["t"]
    assert inviato["config"]["wireless"] == [{"config_name": "wifi-device", "config_value": "radio0", "channel": 6},
                                             {"config_name": "wifi-iface", "config_value": "r0", "disabled": "1"}]


def test_stato_per_radio_e_scelte_in_un_colpo_solo():
    modello = {"id": "t", "config": reti.costruisci("N", "password123", 30, False)}
    g0, g1 = sorted(reti.sezioni_template(modello))
    sez = {"r2": {"ssid": "N", "device": "radio2"}, "sta": {"ssid": "N", "device": "radio3", "mode": "sta"}}
    spenta = {"config": {"wireless": [{"config_name": "wifi-iface", "config_value": g1, "disabled": "1"}]}}
    s = reti.stato_radio(sez, spenta, [modello], ["t"])["N"]
    assert {k: v["acceso"] for k, v in s.items()} == {"radio0": True, "radio1": False, "radio2": True}
    # template tolto ma AP non ancora aggiornato: le sue sezioni non contano più
    assert "radio0" not in reti.stato_radio({g0: {"ssid": "N", "device": "radio0"}}, {}, [modello], []).get("N", {})
    inviato = {}

    class Risposta:
        status_code = 200

        def __init__(self, d):
            self.d = d

        def raise_for_status(self):
            pass

        def json(self):
            return self.d

    class C:
        async def get(self, path):
            return Risposta({"config": {"backend": "b", "templates": [], "config": {"wireless": [
                {"config_name": "wifi-device", "config_value": "radio0"},
                {"config_name": "wifi-iface", "config_value": g0, "disabled": "1"}]}}})

        async def patch(self, path, json):
            inviato.update(json["config"])
            return Risposta(json)

    asyncio.run(reti.scrivi_ap(type("O", (), {"c": C()})(), "d", {g0: None, g1: "1"}, ["t"]))
    assert inviato["templates"] == ["t"]
    assert inviato["config"]["wireless"] == [{"config_name": "wifi-device", "config_value": "radio0"},
                                             {"config_name": "wifi-iface", "config_value": g1, "disabled": "1"}]


def test_banda_assegna_in_un_colpo_solo_e_l_ultima_spenta_toglie_il_template(monkeypatch):
    from owlnest import main
    modello = {"id": "t", "config": reti.costruisci("N", "password123", 30, False)}
    g0, g1 = sorted(reti.sezioni_template(modello))
    ap_stato = {"templates": [], "config": {}}
    scritture = []

    class AP:
        async def call(self, obj, metodo, args=None):
            return {"values": {f"radio{i}": {".type": "wifi-device", "band": b} for i, b in enumerate(("2g", "5g"))}}

        async def vede_vlan(self, rete):
            return True

    class OW:
        async def dispositivi(self):
            return [{"nome": "ap1", "id": "d", "mac": "", "ip": "", "config": "applied", "gruppo": "g"}]

    class Richiesta:
        def __init__(self, radio, acceso):
            self.dati = {"ap": "d", "ssid": "N", "radio": radio, "acceso": acceso}

        async def json(self):
            return self.dati

    async def templates_di(ow, d):
        return {"config": ap_stato["config"]}, list(ap_stato["templates"])

    async def scrivi_ap(ow, d, scelte, templates=None):
        scritture.append((scelte, templates))
        if templates is not None:
            ap_stato["templates"] = templates
        ap_stato["config"] = {"wireless": [{"config_name": "wifi-iface", "config_value": n, "disabled": v} for n, v in scelte.items() if v]}

    async def elenco(ow):
        return [modello]

    async def esegui(request, u, azione, oggetto, dettagli, fn):
        return await fn()

    async def niente(nome):
        return None

    for cosa, con in (("scrittura", lambda r: "u"), ("esegui", esegui), ("rete_lan", lambda: "192.0.2.1/24"), ("_controlla_radio", niente)):
        monkeypatch.setattr(main, cosa, con)
    for cosa, con in (("templates_di", templates_di), ("scrivi_ap", scrivi_ap), ("elenco", elenco)):
        monkeypatch.setattr(reti, cosa, con)
    monkeypatch.setitem(main.ctx, "ow", OW())
    monkeypatch.setitem(main.stato, "ap", {"ap1": {}})
    monkeypatch.setitem(main.ctx, "aps", {"ap1": AP()})
    monkeypatch.setitem(main.stato, "openwisp", [{"nome": "ap1", "id": "d", "mac": "", "ip": "", "config": "applied", "gruppo": "g"}])
    asyncio.run(main.api_reti_banda(Richiesta("radio0", True)))
    assert scritture[-1] == ({g0: None, g1: "1"}, ["t"])
    asyncio.run(main.api_reti_banda(Richiesta("radio1", True)))
    assert scritture[-1] == ({g0: None, g1: None}, None)
    asyncio.run(main.api_reti_banda(Richiesta("radio1", False)))
    asyncio.run(main.api_reti_banda(Richiesta("radio0", False)))
    assert scritture[-1] == ({g0: None, g1: None}, [])
