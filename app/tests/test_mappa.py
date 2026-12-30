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


INV = {"host": [
    {"id": "h1", "nome": "h1", "ip": "198.51.100.2", "guest": [
        {"id": 100, "nome": "router", "tipo": "qemu", "stato": "running",
         "nic": [{"nome": "net0", "mac": "02:00:00:00:00:01", "bridge": "vmbr0"}, {"nome": "net1", "mac": "02:00:00:00:00:02", "bridge": "vmbr1"}]},
        {"id": 101, "nome": "AP1", "tipo": "qemu", "stato": "stopped", "nic": []}],
     "cavi": [{"nic": "nic0", "switch": "s", "porta": 1}, {"nic": "nic1", "switch": "z", "porta": None}]},
    {"id": "h2", "nome": "h2", "ip": "198.51.100.3", "ospitato_da": "h3", "guest": [], "cavi": []},
    {"id": "h3", "nome": "h3", "ip": "198.51.100.4", "servizi": {"docker": 3}, "cavi": [{"nic": "e0", "switch": "s", "porta": 4}],
     "guest": [{"id": 1, "nome": "x", "tipo": "qemu", "stato": "running", "nic": [{"nome": "net0", "mac": "02:00:00:00:00:09", "bridge": "br0"}]}]}]}


def test_inventario_host_ospiti_e_cavi():
    porte = {"switch": {"s": {"ip": "198.51.100.10", "unita": "byte"}, "z": {"ip": "203.0.113.81", "unita": "pacchetti"}},
             "origine": [], "dispositivi": {"internet": {"visto": True, "porte": [["z", 5]], "foglia": [["z", 5]]}}}
    r = costruisci([d("02:00:00:00:00:09", "198.51.100.3")], {"AP1": {"ip": "", "online": False}}, porte, lan="198.51.100.0/24", inventario=INV)
    arc = {(a["da"], a["a"]): a for a in r["archi"]}
    assert "opn" not in {n["id"] for n in r["nodi"]}
    assert arc[("sw:z", "h:h1")]["certo"] is False                       # a monte, dedotto
    assert arc[("h:h1", "sw:s")]["porta"] == "nic0 ↔ porta 1"              # LAN dell'host
    assert arc[("sw:s", "h:h3")]["porta"] == "porta 4 · e0"
    assert ("h:h3", "h:h2") in arc and ("h:h1", "ap:AP1") in arc           # VM annidata, VM che e' un AP
    assert sum(1 for a in r["archi"] if a["a"].startswith("g:h1:100")) == 2   # router su due switch virtuali
    assert any(n["nome"] == "3 container Docker" for n in r["nodi"])
    s = next(n for n in r["nodi"] if n["id"] == "sw:s")
    assert s["usate"] == [1, 4] and s["n_porte"] == 5
    assert not any(n["id"] == "d:02:00:00:00:09" for n in r["nodi"])        # l'ospite non compare due volte


def test_vlan_da_ssid_e_da_sottorete():
    aps = {"AP1": {"ip": "198.51.100.9", "online": True}}
    wifi = d("a", "198.51.100.40", wifi={"ap": "AP1", "ssid": "ospiti", "band": "2,4 GHz", "signal": -50})
    lan = d("b", "10.99.30.5")
    r = costruisci([wifi, lan], aps, None, vlan=[{"tag": 30, "nome": "x", "indirizzo": "10.99.30.1/24"}], ssid_vlan={"ospiti": 20})
    v = {n["id"]: n.get("vlan") for n in r["nodi"]}
    assert v["d:a"] == 20 and v["d:b"] == 30
    assert {a["a"]: a.get("vlan") for a in r["archi"]}["d:a"] == 20


def test_tabella_mac_dello_switch_decide_la_porta():
    porte = {"switch": {"s": {"ip": "198.51.100.10", "unita": "byte"}}, "origine": [], "dispositivi": {}}
    scoperta = {"host": {"198.51.100.10": {"snmp": {"nome": "s", "lldp": [{"porta_locale": "7", "nome": "altro", "porta": "1"}],
                                                      "fdb": [{"mac": "aa:aa:aa:00:00:01", "porta": "3", "vlan": 30}, {"mac": "aa:aa:aa:00:00:01", "porta": "7", "vlan": 30},
                                                              {"mac": "aa:aa:aa:00:00:02", "porta": "7", "vlan": None}]}},
                          "198.51.100.77": {"mac": "aa:aa:aa:00:00:03", "tipo": "stampante", "mdns": {"nomi": ["hp-stampa"], "servizi": []}}}}
    r = costruisci([d("aa:aa:aa:00:00:01", "198.51.100.50"), d("aa:aa:aa:00:00:02", "198.51.100.51")], {}, porte, scoperta=scoperta)
    arc = {a["a"]: a for a in r["archi"]}
    assert arc["d:aa:aa:aa:00:00:01"]["da"] == "sw:s" and arc["d:aa:aa:aa:00:00:01"]["porta"] == "porta 3"
    assert "d:aa:aa:aa:00:00:02" not in arc          # visto solo su una porta verso un altro switch: non e' la sua porta
    assert arc["d:aa:aa:aa:00:00:01"].get("vlan") == 30
    assert next(n for n in r["nodi"] if n["id"] == "d:aa:aa:aa:00:00:03")["nome"] == "hp-stampa"   # trovato dalla scoperta, owlnest non lo conosceva


def test_ssid_vlan_dal_uci_dell_ap():
    from owlnest.mappa import ssid_vlan_da_uci
    w = {"a": {".type": "wifi-iface", "ssid": "ospiti", "network": ["sedeA"]}, "b": {".type": "wifi-iface", "ssid": "casa", "network": ["lan"]},
         "c": {".type": "wifi-iface", "ssid": "senza"}, "d": {".type": "wifi-iface", "ssid": "diretta", "network": "v20"}}
    n = {"x": {".type": "device", "name": "br-sedeA", "ports": ["lan1.10"]}, "y": {".type": "interface", ".name": "sedeA", "device": "br-sedeA"},
         "z": {".type": "interface", "device": "br-lan"}, "lan": {".type": "interface", "device": "br-lan"}, "v20": {".type": "interface", "device": "eth1.20"}}
    n["sedeA"] = n.pop("y")
    assert ssid_vlan_da_uci(w, n) == {"ospiti": 10, "diretta": 20}


def test_porte_su_dal_driver_e_tabella_mac():
    porte = {"switch": {"s": {"ip": "198.51.100.10", "unita": "byte"}}, "origine": [], "dispositivi": {}}
    scoperta = {"host": {"198.51.100.10": {"tipo": "switch", "driver": {"nome": "x", "dati": {
        "info": {"modello": "GS999"}, "porte": [{"n": i, "nome": str(i), "su": i in (1, 3), "velocita": "1 Gbps"} for i in range(1, 9)],
        "fdb": [{"mac": "aa:aa:aa:00:00:09", "porta": "3", "vlan": None}]}}}}}
    r = costruisci([d("aa:aa:aa:00:00:09", "198.51.100.60")], {}, porte, scoperta=scoperta)
    s = next(n for n in r["nodi"] if n["id"] == "sw:s")
    assert s["n_porte"] == 8 and s["su"] == [1, 3] and s["modello"] == "GS999" and s["velocita"] == {"1": "1 Gbps", "3": "1 Gbps"}
    assert {a["a"]: a["porta"] for a in r["archi"]}["d:aa:aa:aa:00:00:09"] == "porta 3"
    assert not any(n.get("ip") == "198.51.100.10" and n["tipo"] != "switch" for n in r["nodi"])   # lo switch non compare anche come dispositivo


def test_ap_dal_lato_della_sonda_sta_dietro_la_sua_porta():
    visti = {m: {"visto": True, "porte": [["s", 5], ["s", p]], "foglia": [["s", p]]} for m, p in (("a", 1), ("b", 2), ("c", 3), ("e", 4))}
    porte = {"switch": {"s": {"ip": "198.51.100.10"}}, "origine": [["s", 5]],
             "dispositivi": {**visti, "p": {"visto": True, "porte": [], "foglia": []}, "q": {"visto": False, "porte": []}}}
    aps = {"AP9": {"ip": "198.51.100.21", "online": True}}
    disp = [d("p", "198.51.100.21"), d("q", "198.51.100.22"), d("w", "198.51.100.40", wifi={"ap": "AP9", "ssid": "casa"})]
    r = costruisci(disp, aps, porte, inventario=INV)
    assert padre(r, "ap:AP9") == {"da": "sw:s", "a": "ap:AP9", "porta": "porta 5", "certo": False}
    assert padre(r, "d:w")["da"] == "ap:AP9" and "ap:AP9" not in r["non_collocati"]
    assert "d:q" in r["non_collocati"]                      # non ha risposto: nessuna deduzione
    for v in porte["dispositivi"].values():                 # due porte sempre presenti: non si sa quale sia
        if v["porte"]:
            v["porte"].append(["s", 1])
    assert "ap:AP9" in costruisci(disp, aps, porte, inventario=INV)["non_collocati"]


def test_ap_usato_come_switch():
    visti = {m: {"visto": True, "porte": [["s", 5], ["s", q]], "foglia": [["s", q]]} for m, q in (("a", 1), ("b", 2), ("c", 3), ("e", 4))}
    fermo = {"visto": True, "porte": [], "foglia": []}
    porte = {"switch": {"s": {"ip": "198.51.100.10"}, "t": {"ip": "198.51.100.11"}}, "origine": [["s", 5]],
             "dispositivi": {**visti, "p": fermo, "q": fermo, "h": fermo, "f": fermo},
             "ap": {"AP8": {"ip": "198.51.100.21", "su": ["lan1", "lan2", "lan3", "lan4"],
                            "porte": {"a": "lan1", "b": "lan1", "c": "lan1", "q": "lan4", "h": "lan3", "f": "lan4"}}}}
    aps = {"AP8": {"ip": "198.51.100.21", "online": True}, "AP9": {"ip": "198.51.100.22", "online": True}}
    inv = {"host": [{"id": "hh", "nome": "hh", "ip": "198.51.100.23", "guest": [], "cavi": [{"nic": "e0", "switch": "s", "porta": 4}]},
                    {"id": "mm", "nome": "mm", "ip": "198.51.100.26", "guest": [], "ospitato_da": "", "cavi": [{"nic": "e0", "switch": "s", "porta": 1}, {"nic": "e1", "switch": "z", "porta": None}]}]}
    porte["switch"]["z"] = {"ip": "203.0.113.81"}
    porte["dispositivi"]["internet"] = {"visto": True, "porte": [["z", 5], ["s", 5]], "foglia": []}
    disp = [d("p", "198.51.100.21"), d("q", "198.51.100.22"), d("h", "198.51.100.23"), d("f", "198.51.100.24"), d("a", "198.51.100.25"),
            d("w", "198.51.100.40", wifi={"ap": "AP9", "ssid": "casa"})]
    r = costruisci(disp, aps, porte, inventario=inv)
    assert padre(r, "ap:AP8")["da"] == "sw:s"
    assert padre(r, "ap:AP9") == {"da": "ap:AP8", "a": "ap:AP9", "porta": "porta lan4", "certo": True}
    assert padre(r, "h:hh") == {"da": "ap:AP8", "a": "h:hh", "porta": "porta lan3", "certo": True}   # misurato: vale piu' del cavo dichiarato
    assert padre(r, "d:f")["da"] == "ap:AP8" and padre(r, "d:w")["da"] == "ap:AP9"
    assert padre(r, "d:a") == {"da": "sw:s", "a": "d:a", "porta": "porta 1", "certo": True}          # dalla parte del router: resta sullo switch
    assert padre(r, "sw:t") == {"da": "ap:AP8", "a": "sw:t", "porta": "porta lan2", "certo": False}  # per esclusione
    porte["ap"]["AP8"]["su"].append("lan5")                                                             # due porte libere: non si sceglie
    assert "sw:t" in costruisci(disp, aps, porte, inventario=inv)["non_collocati"]


def test_mappa_dalle_tabelle_di_ogni_switch():
    """s: switch con i contatori; g: switch gestito (SNMP) dietro s. Nessun cavo dichiarato."""
    R = "02:00:00:00:00:99"
    disp = [d(R, "198.51.100.1"), d("aa:g", "198.51.100.12"), d("aa:1", "198.51.100.31"), d("aa:2", "198.51.100.32"), d("aa:3", "198.51.100.33"),
            d("aa:4", "198.51.100.34"), d("aa:5", "198.51.100.35")]
    inv = {"host": [{"id": "h", "nome": "h", "ip": "198.51.100.2", "cavi": [], "guest": [
        {"id": 1, "nome": "router", "tipo": "qemu", "stato": "running", "nic": [{"nome": "net0", "mac": R, "bridge": "b"}]}]}]}
    porte = {"switch": {"s": {"ip": "192.0.2.5"}, "g": {"ip": "198.51.100.12"}}, "origine": [], "dispositivi": {},
             "tabelle": {"s": {"sonda": 5, "mac": {R: 1, "aa:g": 2, "aa:1": 2, "aa:2": 3, "aa:3": 4, "aa:4": 4}}}}
    fdb = [{"mac": m, "porta": q, "vlan": None} for m, q in ((R, "8"), ("aa:2", "8"), ("aa:1", "3"))]
    scoperta = {"host": {"198.51.100.12": {"snmp": {"nome": "g", "fdb": fdb}, "driver": {"dati": {"porte": [
        {"n": i, "nome": str(i), "su": i in (3, 4, 8), "velocita": "", "pvid": 10 if i == 4 else 1} for i in range(1, 9)]}}}}}
    r = costruisci(disp, {}, porte, lan="198.51.100.1/24", inventario=inv, scoperta=scoperta)
    assert padre(r, "sw:s") == {"da": "h:h", "a": "sw:s", "porta": "porta 1", "certo": True}
    assert padre(r, "h:h")["da"] == "internet"
    assert padre(r, "sw:g") == {"da": "sw:s", "a": "sw:g", "porta": "porta 2 ↔ porta 8", "certo": True}
    assert (padre(r, "d:aa:1")["da"], padre(r, "d:aa:1")["porta"]) == ("sw:g", "porta 3")        # sta dietro tutti e due: vale l'ultimo
    assert padre(r, "d:aa:2")["porta"] == "porta 3" and padre(r, "d:aa:2")["da"] == "sw:s"
    assert padre(r, "u:sw:s:4") == {"da": "sw:s", "a": "u:sw:s:4", "porta": "porta 4", "certo": False}   # due apparati, una porta
    assert {a["a"] for a in r["archi"] if a["da"] == "u:sw:s:4"} == {"d:aa:3", "d:aa:4"}
    ignoto = next(n for n in r["nodi"] if n["id"] == "x:g:4")
    assert ignoto["vlan"] == 10 and padre(r, "x:g:4")["da"] == "sw:g"
    assert "d:aa:5" in r["non_collocati"]


def test_router_con_un_indirizzo_per_vlan_e_apparato_in_vlan():
    """Il router si mostra con l'indirizzo di una VLAN: senza ARP la mappa non sapeva da che parte sta, e l'AP con tutto cio' che ha dietro restava fuori."""
    R, L = "02:00:00:00:00:99", "198.51.100.1"
    disp = [d(R, "10.99.10.2"), d("aa:p", "198.51.100.21"), d("aa:t", "198.51.100.3"), d("aa:1", "198.51.100.31"), d("aa:h", "198.51.100.2"),
            d("aa:o", "10.99.10.111", nome="odroid", online=False), {**d("ba:x", "10.99.10.9", online=False), "mac_privato": True}]
    inv = {"host": [{"id": "h", "nome": "h", "ip": "198.51.100.2", "cavi": [], "guest": [
        {"id": 1, "nome": "router", "tipo": "qemu", "stato": "running", "nic": [{"nome": "net0", "mac": R, "bridge": "b"}]}]}]}
    porte = {"switch": {"s": {"ip": "192.0.2.5"}, "t": {"ip": "198.51.100.3"}}, "origine": [], "dispositivi": {},
             "tabelle": {"s": {"sonda": 5, "mac": {"aa:h": 1, "aa:p": 5, "aa:t": 5, "aa:1": 2}}, "t": {"sonda": 1, "mac": {"aa:h": 1, "aa:p": 1, "aa:1": 1}}},
             "ap": {"AP1": {"ip": "198.51.100.21", "su": ["lan1", "lan2"], "porte": {"aa:h": "lan1", "aa:1": "lan1"}}}}
    scoperta = {"host": {"198.51.100.3": {"driver": {"dati": {"porte": [{"n": i, "nome": str(i), "su": i in (1, 4), "velocita": "", "pvid": 10 if i > 2 else 1}
                                                                                 for i in range(1, 6)]}}}}}
    def fai(disp):
        return costruisci(disp, {"AP1": {"ip": "198.51.100.21", "online": True}}, porte, lan=L + "/24", inventario=inv, scoperta=scoperta,
                          vlan=[{"tag": 10, "nome": "x", "indirizzo": "10.99.10.2/24"}], arp={L: R, "10.99.10.2": R})
    r = fai(disp)
    assert padre(r, "sw:s")["da"] == "h:h" and padre(r, "ap:AP1") == {"da": "sw:s", "a": "ap:AP1", "porta": "porta 5", "certo": True}
    assert padre(r, "sw:t") == {"da": "ap:AP1", "a": "sw:t", "porta": "porta lan2 ↔ porta 1", "certo": False}
    assert padre(r, "d:aa:o") == {"da": "sw:t", "a": "d:aa:o", "porta": "porta 4", "certo": False, "vlan": 10}   # unico apparato vero di quella VLAN
    assert r["non_collocati"] == []
    inv["host"][0]["fdb"] = {"b": {"aa:o": "n0", "aa:p": "n0", "aa:t": "n0"}}   # l'host lo vede dietro la sua scheda: vale lo stesso la porta dello switch
    r = fai([{**x, "online": True} for x in disp])
    assert [(a["da"], a["porta"]) for a in r["archi"] if a["a"] == "d:aa:o"] == [("sw:t", "porta 4")]
    del inv["host"][0]["fdb"]
    r = fai([*disp, d("aa:q", "10.99.10.112", online=False)])   # due candidati: non si sceglie
    assert padre(r, "x:t:4")["da"] == "sw:t" and not any(n["id"] == "d:aa:o" for n in r["nodi"])


def test_tolto_lo_switch_in_linea_la_mappa_parte_ancora_da_internet():
    """Il cavo dichiarato dell'host del router resta verso lo switch di casa: non deve metterlo sotto quello switch, che sta a sua volta sotto l'host."""
    R = "02:00:00:00:00:99"
    disp = [d(R, "198.51.100.1"), d("aa:h", "198.51.100.2"), d("aa:1", "198.51.100.31")]
    inv = {"host": [{"id": "h", "nome": "h", "ip": "198.51.100.2", "cavi": [{"nic": "n0", "switch": "s", "porta": 1}, {"nic": "n1", "switch": "tolto", "porta": None}],
                     "guest": [{"id": 1, "nome": "router", "tipo": "qemu", "stato": "running", "nic": [{"nome": "net0", "mac": R, "bridge": "b"}]}]}]}
    porte = {"switch": {"s": {"ip": "192.0.2.5"}}, "origine": [], "dispositivi": {}, "tabelle": {"s": {"sonda": 5, "mac": {R: 1, "aa:h": 1, "aa:1": 2}}}}
    r = costruisci(disp, {}, porte, lan="198.51.100.1/24", inventario=inv)
    assert padre(r, "h:h") == {"da": "internet", "a": "h:h", "porta": "", "certo": False}
    assert padre(r, "sw:s") == {"da": "h:h", "a": "sw:s", "porta": "n0 ↔ porta 1", "certo": True}
    assert padre(r, "d:aa:1")["da"] == "sw:s" and r["non_collocati"] == []


def test_ap_tra_internet_e_l_host_del_router():
    """AP2 spostato a monte: Internet - AP2 - host del router - s - AP1 - t. Prima restava sotto s, e t non finiva piu' sotto AP1."""
    R = "02:00:00:00:00:99"
    disp = [d(R, "198.51.100.1"), d("aa:h", "198.51.100.2"), d("aa:p", "198.51.100.21"), d("aa:q", "198.51.100.22"), d("aa:t", "198.51.100.3"),
            d("aa:1", "198.51.100.31"), d("aa:2", "198.51.100.32")]
    inv = {"host": [{"id": "h", "nome": "h", "ip": "198.51.100.2", "cavi": [{"nic": "n0", "switch": "s", "porta": 1}], "guest": [
        {"id": 1, "nome": "router", "tipo": "qemu", "stato": "running", "nic": [{"nome": "net0", "mac": R, "bridge": "b"}]}]}]}
    visto = lambda *p: {"visto": True, "porte": [list(x) for x in p], "foglia": [list(p[0])]}
    porte = {"switch": {"s": {"ip": "192.0.2.5"}, "t": {"ip": "198.51.100.3"}}, "origine": [["s", 5]],
             "dispositivi": {"aa:q": visto(("s", 1), ("s", 5)), "aa:h": visto(("s", 1), ("s", 5)), "aa:2": visto(("s", 1), ("s", 5))},
             "tabelle": {"s": {"sonda": 5, "mac": {R: 1, "aa:h": 1, "aa:p": 5, "aa:q": 1, "aa:t": 5, "aa:1": 3, "aa:2": 1}},
                         "t": {"sonda": 1, "mac": {R: 1, "aa:h": 1, "aa:p": 1, "aa:q": 1, "aa:1": 1}}},
             "ap": {"AP1": {"ip": "198.51.100.21", "su": ["lan1", "lan2"], "porte": {"aa:h": "lan1", "aa:1": "lan1", "aa:q": "lan1"}},
                    "AP2": {"ip": "198.51.100.22", "su": ["lan1", "lan3"], "porte": {R: "lan1", "aa:h": "lan1", "aa:p": "lan1", "aa:1": "lan1"}}}}
    aps = {"AP1": {"ip": "198.51.100.21", "online": True}, "AP2": {"ip": "198.51.100.22", "online": True}}
    r = costruisci(disp, aps, porte, lan="198.51.100.1/24", inventario=inv)
    assert padre(r, "ap:AP2") == {"da": "internet", "a": "ap:AP2", "porta": "porta lan3", "certo": False}
    assert padre(r, "h:h") == {"da": "ap:AP2", "a": "h:h", "porta": "porta lan1", "certo": True}
    assert padre(r, "sw:s")["da"] == "h:h" and padre(r, "ap:AP1")["da"] == "sw:s"
    assert padre(r, "sw:t") == {"da": "ap:AP1", "a": "sw:t", "porta": "porta lan2 ↔ porta 1", "certo": False}
    assert padre(r, "d:aa:2") == {"da": "h:h", "a": "d:aa:2", "porta": "", "certo": False}   # sulla porta verso il router: non sotto lo switch
    assert len({a["a"] for a in r["archi"]}) == len(r["archi"]) and r["non_collocati"] == []
    # con la tabella del ponte dell'host (tools/nodo.py) i cavi scritti a mano non servono e le schede si leggono
    h = inv["host"][0]
    h |= {"cavi": [], "nic": [{"nome": "n0", "bridge": "b"}, {"nome": "n1", "bridge": "w"}],
          "fdb": {"b": {"aa:p": "n0", "aa:t": "n0", "aa:1": "n0", "aa:q": "n1"}, "w": {"02:ff": "n1"}}}
    h["guest"][0]["nic"].append({"nome": "net1", "mac": "02:00:00:00:00:98", "bridge": "w"})
    r = costruisci(disp, aps, porte, lan="198.51.100.1/24", inventario=inv)
    assert padre(r, "h:h") == {"da": "ap:AP2", "a": "h:h", "porta": "porta lan1 ↔ n1", "certo": True}
    assert padre(r, "sw:s") == {"da": "h:h", "a": "sw:s", "porta": "n0 ↔ porta 1", "certo": True}
    # stesso AP su una scheda che non va verso Internet: sta sotto l'host, dietro quella scheda
    h["fdb"]["b"]["aa:q"] = "n2"
    r = costruisci(disp, aps, porte, lan="198.51.100.1/24", inventario=inv)
    assert padre(r, "h:h")["da"] == "internet" and padre(r, "ap:AP2") == {"da": "h:h", "a": "ap:AP2", "porta": "n2", "certo": True}
