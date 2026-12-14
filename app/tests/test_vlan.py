import asyncio

import pytest

from owlnest.azioni import ErroreAzione
from owlnest.vlan import VLAN, controlla_rete

OCCUPATE = ["192.0.2.1/24", "172.20.0.1/24", "10.99.0.1/24"]


def test_controlla_rete():
    assert str(controlla_rete("20", "ospiti", "192.168.60.0/24", OCCUPATE, [10])[2]) == "192.168.60.0/24"
    for tag, rete in (("1", "192.168.60.0/24"), ("10", "192.168.60.0/24"), ("20", "172.20.0.0/24"),
                      ("20", "10.99.0.0/24"), ("20", "8.8.8.0/24"), ("20", "192.168.60.0/16"), ("20", "boh")):
        with pytest.raises(ErroreAzione):
            controlla_rete(tag, "x", rete, OCCUPATE, [10])


class Finto:
    """OPNsense in memoria, quanto basta per creare e rimuovere una VLAN."""

    def __init__(self, rompi=""):
        self.opn, self.rompi, self.n = self, rompi, 0
        self.t = {"vlan": [{"uuid": "v1", "tag": "10", "vlanif": "vlan0.1 [X]", "descr": ""}],
                  "interfaccia": [{"identifier": "lan", "if": "em0", "descr": ""}, {"identifier": "opt2", "if": "vlan0.1", "descr": "X"}],
                  "range": [{"uuid": "r1", "interface": "lan"}], "option": [], "alias": [{"uuid": "a0", "name": "altro"}],
                  "regola": [{"uuid": "f0", "description": "mia regola"}]}
        self.ascolto, self.post_fatti = ["lan"], []

    def tabella(self, path):
        for chiave, k in (("vlan_settings", "vlan"), ("assignment", "interfaccia"), ("_range", "range"), ("_option", "option"),
                          ("alias", "alias"), ("filter", "regola")):
            if chiave in path:
                return k
        return None

    async def rows(self, path):
        if "wireguard" in path:
            return []
        return [dict(x) for x in self.t[self.tabella(path)]]

    async def get(self, path):
        if "overview" in path:
            return {"rows": [{"identifier": x["identifier"], "device": x["if"],
                              "addr4": "192.0.2.1/24" if x["identifier"] == "lan" else ""} for x in self.t["interfaccia"]]}
        return {"dnsmasq": {"interface": {k: {"selected": 1} for k in self.ascolto}}}

    async def post(self, path, dati=None):
        self.post_fatti.append(path)
        if self.rompi and self.rompi in path:
            raise ErroreAzione("no")
        k = self.tabella(path)
        if "/add_" in path:
            self.n += 1
            riga = {**next(iter(dati.values())), "uuid": f"n{self.n}"}
            if k == "vlan":
                riga["vlanif"] = "vlan0.2"
            if k == "interfaccia":
                riga["identifier"] = "opt3"
            self.t[k].append(riga)
        elif "/del_" in path:
            ident = path.rsplit("/", 1)[1]
            self.t[k] = [x for x in self.t[k] if ident not in (x.get("uuid"), x.get("identifier"))]
        elif path == "dnsmasq/settings/set":
            self.ascolto = dati["dnsmasq"]["interface"].split(",")


def stato(f):
    return {k: [x.get("uuid") or x.get("identifier") for x in v] for k, v in f.t.items()}, f.ascolto


def test_crea_e_rimuove_lasciando_tutto_come_prima():
    f = Finto()
    prima = stato(f)
    asyncio.run(VLAN(f).crea(999, "prova", "192.168.99.0/24"))
    assert f.ascolto == ["lan", "opt3"] and len(f.t["regola"]) == 5 and f.t["option"][0]["value"] == "192.0.2.1"
    assert asyncio.run(VLAN(f).elenco())[1]["mia"]
    f.post_fatti.clear()
    asyncio.run(VLAN(f).elimina(999))
    assert stato(f) == prima
    dove = [next(i for i, p in enumerate(f.post_fatti) if x in p) for x in ("del_rule", "del_range", "assignment/del_item", "vlan_settings/del_item")]
    assert dove == sorted(dove)


@pytest.mark.parametrize("passo", ["assignment/add_item", "add_range", "add_rule", "filter/apply"])
def test_creazione_fallita_non_lascia_niente(passo):
    f = Finto()
    prima = stato(f)
    f.rompi = passo
    originale = f.post

    async def una_volta(path, dati=None):
        try:
            await originale(path, dati)
        except ErroreAzione:
            f.rompi = ""
            raise
    f.post = una_volta
    with pytest.raises(ErroreAzione):
        asyncio.run(VLAN(f).crea(999, "prova", "192.168.99.0/24"))
    assert stato(f) == prima


def test_non_tocca_le_vlan_altrui():
    f = Finto()
    with pytest.raises(ErroreAzione):
        asyncio.run(VLAN(f).elimina(10))
    assert f.post_fatti == []
