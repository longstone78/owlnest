import asyncio
import time

import pytest

from owlnest import canali, reti
from owlnest.registro import Registro

A, B = "aa:00:00:00:00:01", "bb:00:00:00:00:01"
GIORNO = time.mktime((2026, 12, 30, 14, 0, 0, 0, 0, -1))
NOTTE = time.mktime((2026, 12, 31, 4, 0, 0, 0, 0, -1))


def vic(c, s, mhz=20):
    return {"canale": c, "segnale": s, "mhz": mhz}


def rad(canale, vicini=(), mhz=20, cand=(1, 6, 11)):
    return {"canale": canale, "mhz": mhz, "candidati": list(cand), "vicini": list(vicini)}


def test_caso_vero_due_ap_sullo_stesso_canale():
    # misurato il 30-12-2026: un router vicinissimo sul 6, un vicino debole sull'11, i due AP si sentono a -65
    radio = {"sala": rad(1, [vic(1, -93), vic(6, -15), vic(11, -86)]), "lab": rad(1, [vic(6, -69)])}
    assert canali.assegna("2", radio, {("sala", "lab"): -66, ("lab", "sala"): -64}) == {"lab": 11}


def test_canale_fisso_gli_altri_si_adattano():
    radio = {"sala": rad(1), "lab": rad(1, cand=())}
    assert canali.assegna("2", radio, {("sala", "lab"): -60}) == {"sala": 6}


def test_guadagno_piccolo_non_cambia():
    assert canali.assegna("2", {"a": rad(1, [vic(1, -85)]), "b": rad(6)}, {}) == {}


def test_tre_ap_tre_canali():
    r = {n: rad(1) for n in "abc"}
    s = {(x, y): -60 for x in "abc" for y in "abc" if x != y}
    nuovi = {n: 1 for n in "abc"} | canali.assegna("2", r, s)
    assert sorted(nuovi.values()) == [1, 6, 11]


def test_candidati_5ghz():
    tutti = [*range(36, 65, 4), *range(100, 145, 4), *range(149, 174, 4)]
    assert canali.candidati("5", 80, tutti) == [36]
    assert canali.candidati("5", 160, tutti) == []
    assert canali.candidati("5", 40, tutti) == [36, 44]
    assert canali.candidati("5", 20, tutti) == [36, 40, 44, 48]   # mai quelli con controllo radar
    assert canali.candidati("2", 20, [1, 2, 6]) == [1, 6]


def test_5ghz_senza_alternative_resta_fermo():
    # AP_Sala largo 80 MHz e AP-LAB largo 20 stanno tutti e due nel blocco 36-48
    radio = {"lab": rad(36, cand=(36, 40, 44, 48)), "sala": rad(36, mhz=80, cand=(36,))}
    assert canali.assegna("5", radio, {("sala", "lab"): -82}) == {}
    assert canali.assegna("5", radio | {"sala": rad(36, cand=())}, {("sala", "lab"): -60}) == {"lab": 40}


def test_blocchi_e_sovrapposizione():
    assert canali.blocco(108, 80) == {100, 104, 108, 112}
    assert canali.sovrapposizione("5", 100, 80, 108, 80) == 1 and canali.sovrapposizione("5", 36, 80, 52, 80) == 0
    assert canali.sovrapposizione("2", 1, 20, 6, 20) == 0 and canali.sovrapposizione("2", 1, 20, 3, 20) > 0


def test_vicini_un_apparato_conta_una_volta():
    s = [{"bssid": "74:42:7F:27:E7:99", "channel": 6, "signal": -40, "band": 2},
         {"bssid": "76:42:7F:27:E7:99", "channel": 6, "signal": -42, "band": 2},
         {"bssid": A, "channel": 1, "signal": -50, "band": 2}, {"bssid": "cc:1", "channel": 36, "signal": -50, "band": 5}]
    assert canali.vicini(s, "2", {A}) == [vic(6, -40)]


def _ap(canale, bssid, ssid="casa"):
    return {"online": True, "radio": [{"iface": "w0", "ssid": ssid, "banda": "2.4 GHz", "canale": canale, "bssid": bssid}]}


def test_quando_parte():
    g = canali.condivise({"a": _ap(1, A), "b": _ap(1, B)})
    assert g == {"2": {"a", "b"}} and not canali.condivise({"a": _ap(1, A), "b": _ap(1, B, "altra")})
    f = canali.firma(g)
    assert canali.da_fare(g, ("", 0.0), GIORNO)
    assert not canali.da_fare(g, (f, GIORNO - 3600), GIORNO) and not canali.da_fare(g, (f, 0.0), GIORNO)
    assert canali.da_fare(g, (f, GIORNO), NOTTE + 86400) and not canali.da_fare(g, (f, NOTTE - 60), NOTTE)
    assert not canali.da_fare(g, ("2:a,b,c", GIORNO - 60), GIORNO)   # un AP spento non fa ripartire il giro
    assert canali.da_fare({"2": {"a", "b", "c"}}, (f, GIORNO), GIORNO)


class AP:
    def __init__(self, altro, rotto=False):
        self.altro, self.rotto, self.scansioni, self.canali = altro, rotto, 0, list(range(1, 14))

    async def radio_dettagli(self):
        return {"radio0": {"banda": "2g", "attuale": {"htmode": "HE20"}, "canali": self.canali}}

    async def scansione(self, iface):
        self.scansioni += 1
        if self.rotto:
            raise RuntimeError("no")
        return [{"bssid": self.altro, "channel": 1, "signal": -60, "band": 2}]


class OW:
    """OpenWISP finto: tiene la configurazione di ogni dispositivo."""

    def __init__(self, conf=None):
        self.conf = conf or {}


@pytest.fixture
def scena(tmp_path, monkeypatch):
    ow = OW({"ia": {}, "ib": {}})

    async def scelte(o, did):
        return dict(o.conf[did])

    async def imposta(o, did, voci):
        o.conf[did] = {v["config_value"]: v for v in voci}
    monkeypatch.setattr(reti, "radio_scelte", scelte)
    monkeypatch.setattr(reti, "imposta_radio", imposta)
    disp = {"a": {"id": "ia", "config": "applied"}, "b": {"id": "ib", "config": "applied"}}
    return {"a": AP(B), "b": AP(A)}, {"a": _ap(1, A), "b": _ap(1, B)}, disp, ow, Registro(tmp_path / "r.db")


def giro(s, quando=GIORNO):
    return asyncio.run(canali.giro(*s, adesso=quando))


def test_giro_separa_e_non_insiste(scena):
    scena[3].conf["ia"] = {"radio0": {"config_name": "wifi-device", "config_value": "radio0", "txpower": "11"}}
    assert giro(scena) == {"a": {"radio0": 6}}
    assert scena[3].conf["ia"]["radio0"] == {"config_name": "wifi-device", "config_value": "radio0", "channel": "6", "txpower": "11"}
    assert scena[3].conf["ib"] == {} and scena[4].ultime()[0]["azione"] == "canale scelto da solo"
    assert giro(scena) == {} and scena[0]["a"].scansioni == 1


def test_giro_rispetta_il_canale_a_mano(scena):
    scena[3].conf["ia"] = {"radio0": {"channel": "1"}}
    assert giro(scena) == {"b": {"radio0": 6}}


def test_giro_canale_automatico_resta_modificabile(scena):
    scena[3].conf["ia"] = {"radio0": {"channel": "1"}}
    scena[4].salva_canale_automatico("a", "radio0", 1)
    assert giro(scena) == {"a": {"radio0": 6}}


def test_giro_aspetta_le_modifiche_in_arrivo(scena):
    scena[2]["b"]["config"] = "modified"
    assert giro(scena) == {} and scena[0]["a"].scansioni == 0
    scena[2]["b"]["config"] = "applied"
    assert giro(scena)


def test_giro_ap_che_non_ascolta_resta_fermo(scena):
    scena[0]["a"].rotto = True
    assert giro(scena) == {"b": {"radio0": 6}}


def test_giro_ap_fuori_da_openwisp_resta_fermo(scena):
    del scena[2]["a"]
    assert giro(scena) == {"b": {"radio0": 6}}


def test_giro_canale_in_uso_dato_per_vietato(scena):
    scena[0]["a"].canali = scena[0]["b"].canali = list(range(2, 14))   # l'1 è in uso su tutti e due
    assert giro(scena) == {"a": {"radio0": 6}}
