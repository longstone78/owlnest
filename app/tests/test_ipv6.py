import asyncio

import pytest

from owlnest import ipv6
from owlnest.azioni import ErroreAzione


def test_sottorete_dal_prefisso():
    base = ipv6.ipaddress.ip_network("fd00:1:2::/48")
    assert ipv6.sottorete(base, None) == "fd00:1:2::1/64"
    assert ipv6.sottorete(base, 30) == "fd00:1:2:1e::1/64"
    p = ipv6.prefisso_di_casa("02:00:00:00:00:01")
    assert p.prefixlen == 48 and str(p).startswith("fd")
    assert p == ipv6.prefisso_di_casa("02:00:00:00:00:01") != ipv6.prefisso_di_casa("02:00:00:00:00:02")


class Opn:
    def __init__(self, guasta=False):
        self.item = {"ipaddr": "192.0.2.1/24", "type6": {"": {"selected": 1}, "staticv6": {"selected": 0}}, "ipaddrv6": ""}
        self.righe = {"range": [], "option": []}
        self.scritture, self.guasta = [], guasta

    async def rows(self, path):
        if path.startswith("dnsmasq/settings/search_"):
            return list(self.righe[path.rsplit("_", 1)[1]])
        return []

    async def get(self, path):
        if "get_item" in path:
            return {"interface": dict(self.item)}
        return {"status": "running", "rows": [{"identifier": "lan", "macaddr": "02:00:00:00:00:01"}]}

    async def post(self, path, dati=None):
        self.scritture.append(path)
        if "set_item" in path:
            nuovo = dati["interface"]
            self.item["ipaddrv6"] = nuovo["ipaddrv6"]
            self.item["type6"] = {k: {"selected": int(k == nuovo["type6"])} for k in ("", "staticv6")}
            if self.guasta:
                self.item["ipaddr"] = ""
        elif "/add_" in path:
            tipo = path.rsplit("_", 1)[1]
            self.righe[tipo].append({"uuid": tipo, **dati[tipo]})
        elif "/del_" in path:
            self.righe[path.split("del_")[1].split("/")[0]].clear()
        return {}


def scrittura(opn):
    return type("S", (), {"opn": opn, "post": staticmethod(opn.post)})()


def test_accendi_e_spegni():
    opn = Opn()
    v6 = ipv6.IPv6(scrittura(opn))
    asyncio.run(v6.imposta("lan", True))
    r = asyncio.run(v6.elenco())[0]
    assert r["acceso"] and r["indirizzo"].endswith("::1/64")
    assert opn.righe["range"][0]["ra_router_lifetime"] == "0"
    assert opn.righe["option"][0]["value"] == ""
    asyncio.run(v6.imposta("lan", False))
    assert opn.righe == {"range": [], "option": []} and opn.item["ipaddrv6"] == ""
    asyncio.run(v6.imposta("lan", True))  # riaccesa: stesso prefisso
    assert opn.item["ipaddrv6"] == r["indirizzo"]


def test_se_cambia_altro_non_applica():
    opn = Opn(guasta=True)
    with pytest.raises(ErroreAzione, match="ipaddr"):
        asyncio.run(ipv6.IPv6(scrittura(opn)).imposta("lan", True))
    assert "interfaces/assignment/reconfigure" not in opn.scritture


def test_rete_non_gestita():
    with pytest.raises(ErroreAzione):
        asyncio.run(ipv6.IPv6(scrittura(Opn())).imposta("wan", True))


def test_indirizzi_visti_in_rete():
    from owlnest.merge import unisci_dispositivi
    mac = "02:00:00:00:00:01"
    disp = unisci_dispositivi(leases=[], static_hosts=[{"hwaddr": mac, "host": "a"}], arp=[], discovery=[], wifi_clients=[],
                              ndp=[{"mac": mac, "ip": "fd00::2"}, {"mac": mac, "ip": "fe80::1%x"}, {"mac": "02:00:00:00:00:99", "ip": "fd00::3"}])
    assert [d.get("ipv6") for d in disp] == [["fd00::2"]]
