import sys
from pathlib import Path

from owlnest.cablaggio import PAUSA, VECCHIA, Guardia, firma, unisci_inventario

sys.path.insert(0, str(Path(__file__).parents[2] / "tools"))


def test_inventario_dal_nodo_sostituisce_quello_scritto_a_mano():
    inv = {"host": [{"id": "n", "nome": "n", "cavi": [{"nic": "n0", "switch": "s", "porta": 1}], "guest": []},
                    {"id": "k", "nome": "k", "cavi": [{"nic": "e0", "switch": "s", "porta": 4}]}, {"id": "p", "ospitato_da": "k", "cavi": []}]}
    nodo = {"nodo": "n", "fdb": {"b": {"aa:1": "n1"}}, "host": [{"id": "n", "nome": "n", "guest": [1], "cavi": []}, {"id": "p", "guest": [2], "cavi": []}]}
    r = {h["id"]: h for h in unisci_inventario(inv, [nodo])["host"]}
    assert r["n"]["guest"] == [1] and r["n"]["cavi"] == [] and r["n"]["fdb"] == {"b": {"aa:1": "n1"}}
    assert r["p"]["ospitato_da"] == "k" and r["p"]["guest"] == [2] and r["k"]["cavi"]
    assert unisci_inventario(None, []) is None and unisci_inventario(inv, [])["host"][0]["cavi"]


def test_un_cavo_spostato_fa_ripartire_la_ricerca():
    nodo = lambda s: [{"nodo": "n", "fdb": {"b": {"aa:ap": s, "aa:telefono": "n0"}}}]
    a = firma({"AP": ["lan1", "lan4"]}, nodo("n0"), {"aa:ap"}, None)
    assert a == {"ap:AP": ["lan1", "lan4"], "n:b:aa:ap": "n0"}
    g = Guardia(None)
    assert g.da_rifare(a, None, 0) == ""             # mai fatta: la prima la chiede una persona
    assert g.da_rifare(a, 60, 10_000) == ""
    b = firma({"AP": ["lan1", "lan3"]}, nodo("n1"), {"aa:ap"}, a)
    assert g.da_rifare(b, 60, 10_060) == ""          # una lettura sola non basta
    assert g.da_rifare(b, 60, 10_120) == "cavi cambiati"
    g.fatta(b, 10_120)
    assert g.da_rifare(firma({}, [], {"aa:ap"}, b), 60, 10_180) == ""      # chi tace resta dov'era
    assert g.da_rifare(a, 60, 10_240) == "" and g.da_rifare(a, 60, 10_300) == ""   # pausa
    assert g.da_rifare(a, 60, 10_120 + PAUSA) == "cavi cambiati"
    g.fatta(a, 20_000)
    assert g.da_rifare(a, VECCHIA + 1, 20_000 + PAUSA) == "ricerca vecchia"


def test_tabella_del_ponte():
    from nodo import tabella
    r = [{"mac": "AA:1", "ifname": "n1.1", "master": "b", "flags": [], "state": ""}, {"mac": "aa:2", "ifname": "tap1", "master": "b", "state": ""},
         {"mac": "aa:3", "ifname": "n1", "master": "b", "state": "permanent"}, {"mac": "aa:4", "ifname": "n1", "flags": ["self"], "state": ""}]
    assert tabella(r, {"n1": "n1", "n1.1": "n1"}) == {"b": {"aa:1": "n1"}}
