from owlnest.mappa import costruisci, tipo_dispositivo


def d(mac, ip, nome="x", online=True, wifi=None):
    return {"mac": mac, "ip": ip, "nome": nome, "online": online, "wifi": wifi}


PORTE = {"switch": {"zyxel": {"ip": "10.0.0.2"}, "m": {"ip": "10.0.0.3"}}, "origine": [["m", 4]],
         "dispositivi": {"a": {"visto": True, "foglia": [["m", 3]]}, "b": {"visto": True, "foglia": []},
                         "internet": {"visto": True, "porte": [["zyxel", 5], ["zyxel", 8], ["m", 4]]}}}


def padre(r, nid):
    return next(a for a in r["archi"] if a["a"] == nid)


def test_senza_porte_tutto_sotto_il_router():
    r = costruisci([d("a", "1.1.1.1")], {}, None)
    assert padre(r, "d:a")["da"] == "opn" and padre(r, "d:a")["certo"]


def test_porte_e_wifi():
    disp = [d("a", "1.1.1.1"), d("b", "1.1.1.2"), d("c", "1.1.1.3", wifi={"ap": "AP1", "ssid": "casa"}), d("o", "1.1.1.4", online=False)]
    r = costruisci(disp, {"AP1": {"ip": "9.9.9.9", "online": True}}, PORTE)
    assert padre(r, "d:a") == {"da": "sw:m", "a": "d:a", "porta": "porta 3", "certo": True}
    assert padre(r, "d:b") == {"da": "opn", "a": "d:b", "porta": "", "certo": True}   # ping ok, nessun'altra porta: lato sonda
    assert padre(r, "d:c")["da"] == "ap:AP1"
    assert r["nascosti"] == 1
    assert padre(r, "sw:m")["porta"] == "porta 4"
    assert padre(r, "sw:zyxel")["da"] == "internet"   # in linea: il ping a Internet passa dalle sue porte
    assert padre(r, "opn")["da"] == "sw:zyxel"


def test_switch_e_ap_non_sono_dispositivi():
    disp = [d("s", "10.0.0.3"), d("p", "9.9.9.9")]
    r = costruisci(disp, {"AP1": {"ip": "9.9.9.9", "online": True}}, PORTE)
    assert not any(n["id"] in ("d:s", "d:p") for n in r["nodi"])
    assert r["non_collocati"] == ["ap:AP1"]   # nessuna misura: non si inventa una linea


def test_tipo_dispositivo():
    assert tipo_dispositivo("Galaxy-S21", "", True) == "telefono"
    assert tipo_dispositivo("x", "Synology Incorporated", False) == "server"
    assert tipo_dispositivo("x", "NETGEAR", False) == "rete"
    assert tipo_dispositivo("sconosciuto", "", True) == "telefono" and tipo_dispositivo("sconosciuto", "", False) == "altro"


def test_switch_fuori_dalla_lan_e_in_linea():
    porte = {"switch": {"z": {"ip": "203.0.113.81"}, "m": {"ip": "203.0.113.239"}}, "origine": [["m", 4]], "dispositivi": {}}
    r = costruisci([], {}, porte, lan="198.51.100.1/24")
    assert padre(r, "sw:z")["da"] == "internet" and padre(r, "opn")["da"] == "sw:z"
    assert padre(r, "sw:m")["da"] == "opn"   # ha la porta di partenza della sonda: sta dal lato LAN


def test_senza_misura_non_collocato():
    porte = {"switch": {"m": {"ip": "203.0.113.3"}, "s": {"ip": "203.0.113.4"}}, "origine": [["m", 4]], "dispositivi": {}}
    r = costruisci([d("z", "1.1.1.9")], {}, porte)
    assert set(r["non_collocati"]) == {"sw:s", "d:z"}


def test_dispositivo_su_switch_in_linea_non_collocato():
    porte = {"switch": {"z": {"ip": "203.0.113.81"}, "m": {"ip": "203.0.113.3"}}, "origine": [["m", 4]],
             "dispositivi": {"a": {"visto": True, "foglia": [["z", 5]]}, "internet": {"visto": True, "porte": [["z", 5], ["z", 8]]}}}
    r = costruisci([d("a", "1.1.1.1")], {}, porte)
    assert r["non_collocati"] == ["d:a"]


def test_ruolo_nmap_cambia_icona():
    riconosciuti = {"dispositivi": {"a": {"os": "Ubuntu Linux", "ruolo": "Host Docker"}}}
    r = costruisci([d("a", "1.1.1.1", nome="Realtek")], {}, None, riconosciuti=riconosciuti)
    n = next(x for x in r["nodi"] if x["id"] == "d:a")
    assert n["icona"] == "server" and n["os"] == "Ubuntu Linux" and n["ruolo"] == "Host Docker"
