import asyncio

import pytest

from owlnest import reti
from owlnest.azioni import ErroreAzione


SPENTO = {"scelto": False, "piano": None}


def test_nomi_entro_15_e_lettura():
    c = reti.costruisci("Ospiti", "password123", 4094, True)
    nomi = [i["name"] for i in c["interfaces"]]
    assert all(len("br-" + nomi[0]) <= 15 and len(n) <= 15 for n in nomi) and len(set(nomi)) == 3
    assert reti.leggi({"id": "x", "config": c}) == {"id": "x", "ssid": "Ospiti", "vlan": 4094, "isola": True, "roaming": False,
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
    monkeypatch.setitem(main.ctx, "reg", type("R", (), {"note_vlan": lambda self: {}, "roaming": lambda self: {}})())
    monkeypatch.setitem(main.stato, "ap", {"ap1": {"radio": [{"ssid": "solo-locale"}, {"ssid": "solo-locale"}]}})
    monkeypatch.setitem(main.stato, "openwisp", [{"nome": "ap1", "id": "d", "mac": "", "ip": "", "config": "applied", "gruppo": "g"}])
    monkeypatch.setattr(reti, "elenco", elenco)
    monkeypatch.setattr(reti, "templates_di", templates_di)

    class AP:
        async def call(self, obj, metodo, args=None):
            return {"values": {"radio0": {".type": "wifi-device", "band": "2g"}, "a": {"ssid": "solo-locale", "device": "radio0"}}}
    monkeypatch.setitem(main.ctx, "aps", {"ap1": AP()})
    r = asyncio.run(main.api_reti(None))
    assert r["ap"][0]["reti"] == ["r"] and r["fisse"] == [{"ssid": "Casa", "tipo": "casa", "ap": ["ap1"], "roaming": SPENTO},
                                                     {"ssid": None, "tipo": "ospiti", "ap": [], "attiva": False, "roaming": SPENTO}]
    assert r["altre"] == [{"ssid": "solo-locale", "ap": {"ap1": True}, "roaming": SPENTO}]
    assert r["reti"][0]["roaming"] == SPENTO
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



def _ap_con_password_per_vlan():
    """La configurazione di un AP con una sola rete e una password per ognuna delle VLAN 10, 20 e 30."""
    w = {"multi": {".type": "wifi-iface", "device": "radio0", "mode": "ap", "ssid": "Sedi", "encryption": "psk2+ccmp", "dynamic_vlan": "1"}}
    n = {"lan": {".type": "interface", "device": "br-lan"}}
    for nome, v in (("a", 10), ("b", 20), ("c", 30)):
        w[f"v{nome}"] = {".type": "wifi-vlan", "iface": "multi", "name": nome, "vid": str(v), "network": f"sede{nome}"}
        w[f"s{nome}"] = {".type": "wifi-station", "iface": "multi", "key": f"password-{v}", "vid": str(v)}
        n[f"br{nome}"] = {".type": "device", "type": "bridge", "name": f"br-{nome}", "ports": [f"lan1.{v}"]}
        n[f"sede{nome}"] = {".type": "interface", "proto": "none", "device": f"br-{nome}"}
    return w, n


def test_importa_una_rete_con_una_password_per_vlan():
    w, n = _ap_con_password_per_vlan()
    d = reti.da_uci(w, "Sedi", n)
    assert d["chiavi"] == {10: "password-10", 20: "password-20", 30: "password-30"} and d["banda"] == "2g"
    mandati = []

    class C:
        async def post(self, path, json):
            mandati.append(json)
            return _R({"id": "t"})

        async def put(self, path, json):
            return await self.post(path, json)

        async def _tutti(self, path):
            return [{"id": "t", **mandati[0]}] if mandati else []

    ow = C()
    ow.c = ow
    asyncio.run(reti.salva(ow, d, "o", None, senza_vlan=True))
    t = {"id": "t", **mandati[0]}
    assert reti.leggi(t) == {"id": "t", "ssid": "Sedi", "vlan": None, "vlans": [10, 20, 30], "isola": False, "roaming": False,
                             "nascosta": False, "sicurezza": "wpa2", "banda": "2g"}
    assert reti.chiavi_di(t) == d["chiavi"]
    r = reti.accessi([{"nome": "ap", "sezioni": {}, "assegnati": ["t"], "bande": {"Sedi": {"radio0": {"acceso": True}}}}], [t], set())
    assert [(v["vlan"], v["chiave"]) for v in r] == sorted(d["chiavi"].items())  # un riquadro per VLAN
    s = reti.sezioni_template(t)
    assert sorted((x["device"], x["disabled"]) for x in s.values()) == [("radio0", "0"), ("radio1", "1")]
    # <ifname>-<name> deve stare nei 15 caratteri di Linux, e netjsonconfig fonde le voci con lo stesso name
    voci = [x for c in (reti.costruisci_multi(n, {4094: "password123", 10: "password456"}, {**d, "banda": ""}) for n in ("A", "B"))
            for x in c["wireless"]]
    nomi = [x["name"] for x in voci if x["config_name"] == "wifi-vlan"]
    ifname = [x["ifname"] for x in voci if x["config_name"] == "wifi-iface"]
    assert len(set(nomi)) == len(nomi) == 8 and max(map(len, nomi)) + 1 + max(map(len, ifname)) <= 15
    # Modifica: nome e bande cambiano, le password restano
    asyncio.run(reti.salva(ow, {"ssid": "Sedi2", "banda": "", "chiave": "", "vlan": ""}, "o", "t"))
    assert reti.chiavi_di(mandati[1]) == d["chiavi"] and reti.leggi({"id": "t", **mandati[1]})["ssid"] == "Sedi2"
    with pytest.raises(ErroreAzione):
        asyncio.run(reti.salva(ow, {"ssid": "Sedi", "chiave": "unapassword"}, "o", "t"))


def test_password_per_vlan_che_non_si_sanno_riprodurre():
    for guasta in (lambda w, n: w["sa"].update(mac="02:00:00:00:00:01"), lambda w, n: n.pop("sedea"),
                   lambda w, n: w["multi"].update(key="password123", network="lan"), lambda w, n: w["multi"].update(encryption="sae")):
        w, n = _ap_con_password_per_vlan()
        guasta(w, n)
        with pytest.raises(ErroreAzione):
            reti.da_uci(w, "Sedi", n)


def test_importa_una_rete_su_una_vlan_sola():
    _, n = _ap_con_password_per_vlan()
    w = {"x": {".type": "wifi-iface", "ssid": "X", "network": "sedea", "encryption": "psk2", "key": "password123", "device": "radio0"}}
    assert reti.da_uci(w, "X", n)["vlan"] == 10


def test_il_pulsante_importa_e_collegato():
    """Il gestore del pulsante era sparito riscrivendo la pagina: premerlo non faceva niente."""
    from pathlib import Path
    js = (Path(reti.__file__).parent / "static" / "app.js").read_text()
    assert 'data-importa="' in js and 'closest("[data-importa]")' in js and '"/api/reti/importa"' in js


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
        def __init__(self, chiave, spenta="0"):
            self.chiave, self.spenta = chiave, spenta

        async def call(self, obj, metodo, args=None):
            return {"values": {"a": {"ssid": "Locale", "network": "lan", "encryption": "psk2+ccmp", "key": self.chiave, "disabled": self.spenta}}}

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
        fatti.append((dati["chiave"], senza_vlan))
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
    monkeypatch.setitem(main.ctx, "reg", type("R", (), {"roaming": lambda self: {}})())
    monkeypatch.setitem(main.ctx, "aps", {"vecchio": AP("password-vecchia", "1"), "ap1": AP("password123"), "ap2": AP("password123")})
    monkeypatch.setitem(main.stato, "ap", {"ap1": {"radio": [{"ssid": "Locale"}]}, "ap2": {}})
    monkeypatch.setitem(main.stato, "openwisp", [{"nome": "ap2", "id": "d2", "mac": "", "ip": "", "config": "applied", "gruppo": "g"}])
    asyncio.run(main.api_reti_importa(Richiesta({"ssid": "Locale"})))
    asyncio.run(main.api_reti_assegna("r", "d2", Richiesta({"acceso": True})))
    assert fatti == [("password123", True), ("d2", True)]  # dalla rete accesa, non dalla copia spenta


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
    monkeypatch.setitem(main.ctx, "reg", type("R", (), {"roaming": lambda self: {}})())
    monkeypatch.setitem(main.ctx, "aps", {"ap1": AP()})
    monkeypatch.setitem(main.stato, "openwisp", [{"nome": "ap1", "id": "d", "mac": "", "ip": "", "config": "applied", "gruppo": "g"}])
    asyncio.run(main.api_reti_banda(Richiesta("radio0", True)))
    assert scritture[-1] == ({g0: None, g1: "1"}, ["t"])
    asyncio.run(main.api_reti_banda(Richiesta("radio1", True)))
    assert scritture[-1] == ({g0: None, g1: None}, None)
    asyncio.run(main.api_reti_banda(Richiesta("radio1", False)))
    asyncio.run(main.api_reti_banda(Richiesta("radio0", False)))
    assert scritture[-1] == ({g0: None, g1: None}, [])


ACCESO = {"radio0": {"acceso": True, "fissa": False}}


def _ap(nome, ssid, sezioni=None, assegnati=(), rete=None, config_ap=None):
    return {"nome": nome, "id": f"id-{nome}", "sezioni": sezioni or {}, "rete": rete or {}, "config": {"config": config_ap or {}},
            "assegnati": list(assegnati), "bande": {ssid: ACCESO}}


def _a_mano(**cambia):
    return {"default_radio0": {".type": "wifi-iface", "device": "radio0", "mode": "ap", "ssid": "Casa2", "network": "lan",
                               "encryption": "sae-mixed", "key": "password123", **cambia}}


class _Scritti:
    """Un OpenWISP finto che ricorda la configurazione scritta su template e AP."""
    def __init__(self, voci=()):
        self.c, self.modelli, self.ap, self.voci = self, {}, {}, list(voci)

    async def imposta_config_template(self, i, cfg):
        self.modelli[i] = cfg

    async def get(self, path):
        return _R({"config": {"backend": "b", "templates": ["t"], "context": {}, "config": {"network": [1], "wireless": self.voci}}})

    async def patch(self, path, json):
        self.ap[path.split("/")[2]] = json["config"]["config"]
        return _R(json)


def _modello(sicurezza, roaming=True):
    o = {"nascosta": False, "sicurezza": sicurezza, "banda": "", "roaming": roaming}
    return {"id": "t", "config": reti.applica_opzioni(reti.costruisci("Casa2", "password123", None, False), o)}


def test_roaming_tra_il_template_e_una_rete_fatta_a_mano():
    """Il caso vero: un AP ha la rete dal template (802.11r spento da una versione vecchia), l'altro nella sua configurazione."""
    t = _modello("wpa2/3", roaming=False)
    voci = [{"config_name": "wifi-iface", "config_value": "default_radio0", "disabled": "0"}]
    ap = [_ap("sala", "Casa2", assegnati=["t"]), _ap("lab", "Casa2", _a_mano(), config_ap={"wireless": voci})]
    p = reti.piano_roaming("Casa2", ap, [t])
    assert p["possibile"] and not p["attivo"] and p["ap"] == ["sala", "lab"] and p["esclusi"] == []
    ow = _Scritti(voci)
    asyncio.run(reti.accendi_roaming(ow, p))
    w = ow.modelli["t"]["interfaces"][0]["wireless"]
    assert w["ieee80211r"] is True and w["ft_psk_generate_local"] is False
    scritta = ow.ap["id-lab"]["wireless"][0]
    assert scritta == {"config_name": "wifi-iface", "config_value": "default_radio0", "disabled": "0", "ieee80211r": "1",
                       "mobility_domain": w["mobility_domain"], "ft_over_ds": "0", "ft_psk_generate_local": "0"}
    assert ow.ap["id-lab"]["network"] == [1]
    # scritto in OpenWISP conta come fatto, anche se l'AP non l'ha ancora applicato
    ap[1]["config"]["config"] = ow.ap["id-lab"]
    fatto = reti.piano_roaming("Casa2", ap, [{"id": "t", "config": ow.modelli["t"]}])
    assert fatto["attivo"] and not fatto["scritture"]
    assert asyncio.run(reti.spegni_roaming(ow, "Casa2", ap, [{"id": "t", "config": ow.modelli["t"]}])) == ["sala", "lab"]
    assert ow.modelli["t"]["interfaces"][0]["wireless"]["ieee80211r"] is False
    assert ow.ap["id-lab"]["wireless"][0]["ieee80211r"] == "0" and ow.ap["id-lab"]["wireless"][0]["disabled"] == "0"


def test_roaming_solo_tra_reti_davvero_uguali():
    t = _modello("wpa2/3")
    assert reti.piano_roaming("Casa2", [_ap("sala", "Casa2", assegnati=["t"])], [t]) is None  # un AP solo
    for cambia in ({"key": "un-altra-password"}, {"encryption": "psk2"}, {"network": "altra"}, {"encryption": "none", "key": ""}):
        p = reti.piano_roaming("Casa2", [_ap("sala", "Casa2", assegnati=["t"]), _ap("lab", "Casa2", _a_mano(**cambia))], [t])
        assert not p["possibile"] and p["esclusi"] == ["lab"] and not p["scritture"]
    # senza template: due copie fatte a mano, e una terza diversa che resta com'e'
    p = reti.piano_roaming("Casa2", [_ap("a", "Casa2", _a_mano()), _ap("x", "Casa2", _a_mano(key="diversa-123")), _ap("b", "Casa2", _a_mano())], [])
    assert p["ap"] == ["a", "b"] and p["esclusi"] == ["x"] and set(p["scritture"]) == {"id-a", "id-b"}


def test_roaming_con_una_password_per_vlan():
    w, n = _ap_con_password_per_vlan()
    chiavi = {v: f"password-{v}" for v in (10, 20, 30)}
    o = {"nascosta": False, "sicurezza": "wpa2", "banda": "", "isola": False}
    assert not reti.leggi({"id": "t", "config": reti.costruisci_multi("Sedi", chiavi, o)})["roaming"]   # di partenza e' spento
    t = {"id": "t", "config": reti.costruisci_multi("Sedi", chiavi, {**o, "roaming": True})}
    voce = next(x for x in t["config"]["wireless"] if x["config_name"] == "wifi-iface")
    assert voce["ieee80211r"] == voce["ft_psk_generate_local"] == "1"
    p = reti.piano_roaming("Sedi", [_ap("a", "Sedi", assegnati=["t"]), _ap("b", "Sedi", w, rete=n)], [t])
    assert p["possibile"] and p["scritture"]["id-b"] == {"multi": reti.opzioni_roaming(voce["mobility_domain"], "wpa2")}
    # spento resta spento anche modificando la rete
    ow = _Scritti()
    asyncio.run(reti.spegni_roaming(ow, "Sedi", [_ap("a", "Sedi", assegnati=["t"])], [t]))
    spenta = {"id": "t", "config": ow.modelli["t"]}
    assert reti.leggi(spenta)["roaming"] is False and reti.chiavi_di(spenta) == chiavi


def test_spegnere_802_11r_vale_anche_con_un_ap_solo_o_copie_diverse():
    acceso = {"ieee80211r": "1"}
    ap = [_ap("lab", "Casa2", _a_mano(**acceso)), _ap("x", "Casa2", _a_mano(key="diversa-123", **acceso)),
          _ap("y", "Casa2", _a_mano()), _ap("z", "Altra", {"r": {"ssid": "Altra", "ieee80211r": "1"}})]
    ow = _Scritti()
    assert asyncio.run(reti.spegni_roaming(ow, "Casa2", ap[:1], [])) == ["lab"]
    assert asyncio.run(reti.spegni_roaming(ow, "Casa2", ap, [])) == ["lab", "x"] and set(ow.ap) == {"id-lab", "id-x"}
    for resto in (_ap("c", "Casa2", {"cfg1": {"ssid": "Casa2", **acceso}}),
                  _ap("muto", "Casa2", config_ap={"wireless": [{"config_name": "wifi-iface", "config_value": "r0", **acceso}]})):
        with pytest.raises(ErroreAzione, match="802.11r"):
            asyncio.run(reti.spegni_roaming(ow, "Casa2", [resto], []))


def test_802_11r_della_rete_di_casa_e_degli_ospiti():
    cfg = {"interfaces": [{"type": "wireless", "wireless": {"ssid": "{{ x }}", "encryption": {"protocol": "wpa2_personal"}}}]}
    acceso = reti.con_roaming(cfg, True, "ab12")
    w = acceso["interfaces"][0]["wireless"]
    assert (w["ieee80211r"], w["mobility_domain"], w["ft_over_ds"], w["ft_psk_generate_local"]) == (True, "ab12", False, True)
    assert "ieee80211r" not in cfg["interfaces"][0]["wireless"]
    assert reti.con_roaming(acceso, False)["interfaces"][0]["wireless"]["ieee80211r"] is False


def test_la_scelta_di_802_11r_resta_salvata(tmp_path):
    from owlnest.registro import Registro
    r = Registro(tmp_path / "a.db")
    assert r.roaming() == {}
    r.imposta_roaming("Casa2", True); r.imposta_roaming("Lab", True); r.imposta_roaming("Lab", False)
    assert Registro(tmp_path / "a.db").roaming() == {"Casa2": True, "Lab": False}


@pytest.mark.parametrize("scelto", [True, False, None])
def test_un_secondo_ap_segue_la_scelta_di_802_11r(monkeypatch, scelto):
    from owlnest import main
    ow = _Scritti()

    async def tutti(path):
        return [{**_modello("wpa2/3", roaming=False), "name": f"{reti.PREFISSO}Casa2"}]

    async def templates_di(ow, d):
        return {"config": {}}, ["t"] if d == "sala" else []

    async def lette(nome):
        return {}, {} if nome == "sala" else _a_mano()

    ow._tutti = tutti
    monkeypatch.setattr(reti, "templates_di", templates_di)
    monkeypatch.setattr(main, "_wireless_o_niente", lette)
    monkeypatch.setattr(main, "_ap_openwisp", lambda: [(n, {"id": n, "config": "applied"}) for n in ("sala", "lab")])
    scritti = []

    async def scrivi_ap(ow, i, scelte, templates=None, opzioni=None):
        scritti.append((i, opzioni))

    monkeypatch.setattr(reti, "scrivi_ap", scrivi_ap)
    monkeypatch.setitem(main.ctx, "reg", type("R", (), {"roaming": lambda self: {} if scelto is None else {"Casa2": scelto}})())
    dettagli = {}
    asyncio.run(main._roaming_dopo(ow, "Casa2", dettagli))
    if not scelto:
        assert dettagli == {} and not scritti and not ow.modelli
        return
    assert dettagli == {"802.11r": ["sala", "lab"]} and reti.leggi({"id": "t", "config": ow.modelli["t"]})["roaming"]
    assert [i for i, _ in scritti] == ["lab"]


def test_una_rete_spenta_a_mano_resta_spenta_se_owlnest_ci_scrive_altro():
    cfg = {"config": {"wireless": [{"config_name": "wifi-iface", "config_value": "r0", "ieee80211r": "1"}]}}
    assert reti.locali({"r0": {"ssid": "X", "disabled": "1"}}, cfg)["X"]["accesa"] is False
    assert not reti.stato_radio({"r0": {"ssid": "X", "device": "radio0", "disabled": "1"}}, cfg, [], [])["X"]["radio0"]["acceso"]
