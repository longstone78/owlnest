import pytest

from owlnest.wifi import valida_ssid, valida_chiave, qr_wifi, riassumi_scansione, trova_cliente
from owlnest.azioni import ErroreAzione


def test_valida_ssid_ok():
    assert valida_ssid('casa-rossi') == 'casa-rossi'
    assert valida_ssid('  casa  ') == 'casa'


def test_valida_ssid_errori():
    with pytest.raises(ErroreAzione):
        valida_ssid('')
    with pytest.raises(ErroreAzione):
        valida_ssid('a' * 33)
    with pytest.raises(ErroreAzione):
        valida_ssid('caffè')
    with pytest.raises(ErroreAzione):
        valida_ssid('a{b')
    with pytest.raises(ErroreAzione):
        valida_ssid('a"b')


def test_valida_chiave_ok():
    assert valida_chiave('password123') == 'password123'


def test_valida_chiave_errori():
    with pytest.raises(ErroreAzione):
        valida_chiave('corta')
    with pytest.raises(ErroreAzione):
        valida_chiave('a' * 64)
    with pytest.raises(ErroreAzione):
        valida_chiave(' spazio-iniziale')
    with pytest.raises(ErroreAzione):
        valida_chiave('àccentata123')
    with pytest.raises(ErroreAzione):
        valida_chiave('ab{cd}efgh')


def test_qr_wifi():
    assert qr_wifi('Casa;1', 'p:w') == 'WIFI:T:WPA;S:Casa\\;1;P:p\\:w;;'


def test_riassumi_scansione_2_4_ghz():
    reti = [
        {'bssid': 'aa', 'channel': 1, 'band': 2, 'ssid': 'x', 'signal': -50},
        {'bssid': 'bb', 'channel': 1, 'band': 2, 'ssid': 'y', 'signal': -60},
        {'bssid': 'cc', 'channel': 11, 'band': 2, 'ssid': 'z', 'signal': -70},
        {'bssid': 'dd', 'channel': 36, 'band': 5, 'ssid': 'w', 'signal': -40}
    ]
    risultato = riassumi_scansione(reti, '2,4 GHz')
    assert risultato['consigliato'] == 6
    assert risultato['per_canale'] == {1: 2, 11: 1}
    assert 'dd' not in [r['bssid'] for r in risultato['reti']]
    assert risultato['reti'][0]['ssid'] == 'x'


def test_riassumi_scansione_2_4_ghz_propri():
    reti = [
        {'bssid': 'aa', 'channel': 1, 'band': 2, 'ssid': 'x', 'signal': -50},
        {'bssid': 'bb', 'channel': 1, 'band': 2, 'ssid': 'y', 'signal': -60},
        {'bssid': 'cc', 'channel': 11, 'band': 2, 'ssid': 'z', 'signal': -70},
        {'bssid': 'dd', 'channel': 36, 'band': 5, 'ssid': 'w', 'signal': -40}
    ]
    risultato = riassumi_scansione(reti, '2,4 GHz', propri={'aa', 'bb'})
    assert risultato['consigliato'] == 1


def test_riassumi_scansione_5_ghz():
    reti = [
        {'bssid': 'a', 'channel': 36, 'band': 5},
        {'bssid': 'b', 'channel': 36, 'band': 5}
    ]
    risultato = riassumi_scansione(reti, '5 GHz')
    assert risultato['consigliato'] == 44


def test_riassumi_scansione_5_ghz_vuoto():
    risultato = riassumi_scansione([], '5 GHz')
    assert risultato['consigliato'] == 36


def test_trova_cliente():
    aps = {
        'ap1': {'clienti': [{'mac': 'aa:bb', 'signal': -70, 'ap': 'ap1'}]},
        'ap2': {'clienti': [{'mac': 'aa:bb', 'signal': -50, 'ap': 'ap2'}]}
    }
    assert trova_cliente(aps, 'aa:bb')['ap'] == 'ap2'


def test_trova_cliente_assente():
    aps = {
        'ap1': {'clienti': [{'mac': 'aa:bb', 'signal': -70, 'ap': 'ap1'}]}
    }
    assert trova_cliente(aps, 'cc:dd') is None


# Regressione 06/12/2026: una PATCH del gruppo senza "templates" svuotava i template e
# OpenWISP toglieva il Wi‑Fi dagli AP. imposta_contesto deve sempre rimandarli.
def test_imposta_contesto_rimanda_i_template():
    import asyncio
    import json as _json

    import httpx

    from owlnest.sources import OpenWISP

    inviati = {}

    def risposta(req: httpx.Request) -> httpx.Response:
        inviati.update(_json.loads(req.content))
        return httpx.Response(200, json={"id": "g1", "templates": inviati.get("templates", [])})

    ow = OpenWISP("https://ow.test", "t")
    ow.c = httpx.AsyncClient(base_url="https://ow.test/api/v1/", transport=httpx.MockTransport(risposta))
    asyncio.run(ow.imposta_contesto({"id": "g1", "name": "g", "templates": ["t1"]}, {"owlnest_ssid": "x"}))
    assert inviati == {"context": {"owlnest_ssid": "x"}, "templates": ["t1"]}
    with pytest.raises(RuntimeError):
        asyncio.run(ow.imposta_contesto({"id": "g1", "name": "g", "templates": []}, {"owlnest_ssid": "x"}))


def test_opzioni_rete():
    from owlnest import reti
    from owlnest.wifi import applica_opzioni, leggi_opzioni, qr_wifi, valida_opzioni

    base = reti.costruisci("x", "password1", 10, True)
    di_partenza = {"nascosta": False, "sicurezza": "wpa2", "banda": ""}
    assert leggi_opzioni(base) == di_partenza
    assert applica_opzioni(base, di_partenza) == base  # niente cambia finché non si tocca nulla
    o = {"nascosta": True, "sicurezza": "wpa3", "banda": "5g"}
    nuovo = applica_opzioni(base, o)
    assert leggi_opzioni(nuovo) == o
    w2g, w5g = [i for i in nuovo["interfaces"] if i["type"] == "wireless"]
    assert w2g["disabled"] and "disabled" not in w5g
    assert w5g["wireless"]["encryption"]["ieee80211w"] == "2" and w5g["wireless"]["ieee80211r"] is False
    assert w5g["wireless"]["ft_psk_generate_local"] is False  # con WPA3 le chiavi passano tra gli AP
    assert applica_opzioni(nuovo, di_partenza) == base
    assert valida_opzioni({"banda": "2g"}, o) == {**o, "banda": "2g"}
    with pytest.raises(ErroreAzione):
        valida_opzioni({"sicurezza": "wep"}, o)
    assert qr_wifi("a", "b", True) == "WIFI:T:WPA;S:a;P:b;H:true;;"


def test_radio():
    from owlnest.wifi import larghezze, valida_radio

    modi = ["HT20", "HT40", "VHT20", "VHT40", "VHT80", "VHT80+80", "HE80", "HE160"]
    assert larghezze("VHT80", "5g", modi) == ["VHT20", "VHT40", "VHT80"]  # un 7530 non fa 160
    assert larghezze("HE80", "2g", modi) == [] and larghezze("HT20", "2g", modi) == ["HT20", "HT40"]
    assert larghezze("", "2g", modi) == []
    radio = {"radio0": {"canali": [1, 6, 11], "larghezze": ["HE20", "HE40"]}}
    assert valida_radio({"radio0": {"channel": "6", "htmode": "", "txpower": "11"}}, radio) == [
        {"config_name": "wifi-device", "config_value": "radio0", "channel": "6", "txpower": "11"}]
    assert valida_radio({"radio0": {}}, radio) == []
    for brutto in ({"radio9": {}}, {"radio0": {"channel": "36"}}, {"radio0": {"txpower": "99"}}):
        with pytest.raises(ErroreAzione):
            valida_radio(brutto, radio)
