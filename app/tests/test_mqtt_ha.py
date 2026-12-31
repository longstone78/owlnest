import json

from owlnest.mqtt_ha import Ponte, id_proposto

D = {"mac": "aa:bb:cc:dd:ee:ff", "nome": "Telefono", "ip": "10.0.0.5", "online": True, "produttore": "X",
     "connessione": "wifi", "wifi": {"ap": "ap1", "ssid": "casa"}}


def stati(msgs):
    return {t: p for t, p in msgs if t.endswith("/stato")}


def test_discovery_e_home():
    p = Ponte(180, avvio=0)
    m = dict(p.messaggi([D], 10))
    cfg = json.loads(m["homeassistant/device_tracker/owlnest_aabbccddeeff/config"])
    assert cfg["device"]["connections"] == [["mac", D["mac"]]] and cfg["name"] is None
    assert m["owlnest/tracker/aabbccddeeff/stato"] == "home"
    assert p.messaggi([D], 20) == []  # niente di nuovo, niente messaggi


def test_ritardo_prima_di_not_home():
    p = Ponte(180, avvio=0)
    p.messaggi([D], 10)
    off = {**D, "online": False}
    assert stati(p.messaggi([off], 100)) == {}  # ancora home
    assert stati(p.messaggi([off], 200)) == {"owlnest/tracker/aabbccddeeff/stato": "not_home"}


def test_offline_appena_avviato_non_cambia_stato():
    p = Ponte(180, avvio=0)
    off = {**D, "online": False}
    assert stati(p.messaggi([off], 30)) == {}
    assert stati(p.messaggi([off], 181)) == {"owlnest/tracker/aabbccddeeff/stato": "not_home"}


def test_id_proposto():
    assert id_proposto("iPhone", "aa:bb:cc:dd:ee:01") == "device_tracker.owlnest_iphone_ddee01"
    assert id_proposto("iPhone", "aa:bb:cc:dd:ee:02") == "device_tracker.owlnest_iphone_ddee02"  # stesso nome, id diverso
    assert id_proposto("Caffè di Zoë - 2", "AA:BB:CC:DD:EE:03") == "device_tracker.owlnest_caffe_di_zoe_2_ddee03"
    for ignoto in ("aa:bb:cc:dd:ee:ff", "", "日本"):  # nome che è solo il MAC, vuoto o senza lettere latine
        assert id_proposto(ignoto, "aa:bb:cc:dd:ee:ff") == "device_tracker.owlnest_aabbccddeeff"


def test_id_proposto_nella_discovery():
    m = dict(Ponte(180, avvio=0).messaggi([D], 10))
    cfg = json.loads(m["homeassistant/device_tracker/owlnest_aabbccddeeff/config"])
    assert cfg["default_entity_id"] == "device_tracker.owlnest_telefono_ddeeff"
    assert cfg["unique_id"] == "owlnest_aabbccddeeff"  # invariato: HA ritrova le entità che ha già
