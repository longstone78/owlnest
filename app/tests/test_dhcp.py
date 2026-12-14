import asyncio

import pytest

from owlnest.azioni import ErroreAzione
from owlnest.dhcp import DHCP, controlla_range


def test_controlla_range():
    assert controlla_range("192.0.2.100", "192.0.2.199", "", "192.0.2.1/24")["end_addr"] == "192.0.2.199"
    assert controlla_range("192.0.2.100", "192.0.2.100", "0", "192.0.2.1/24")["lease_time"] == "0"
    for inizio, fine, durata in (("192.0.2.200", "192.0.2.100", ""), ("192.0.2.1", "192.0.2.9", ""), ("192.0.2.0", "192.0.2.9", ""),
                                 ("192.0.2.100", "192.0.2.255", ""), ("198.51.100.2", "198.51.100.9", ""), ("x", "192.0.2.9", ""),
                                 ("192.0.2.100", "192.0.2.199", "60"), ("192.0.2.100", "192.0.2.199", "-1")):
        with pytest.raises(ErroreAzione):
            controlla_range(inizio, fine, durata, "192.0.2.1/24")


class Finto:
    def __init__(self, stato="running"):
        self.opn, self.stato, self.scritture = self, stato, []
        self.range = [{"uuid": "a", "interface": "lan", "start_addr": "192.0.2.100", "end_addr": "192.0.2.199", "lease_time": ""},
                      {"uuid": "b", "interface": "opt2", "start_addr": "198.51.100.10", "end_addr": "198.51.100.20"}]

    async def get(self, path):
        if "status" in path:
            return {"status": self.stato}
        return {"rows": [{"identifier": "lan", "device": "em0", "addr4": "192.0.2.1/24"},
                         {"identifier": "opt2", "device": "vlan0.1", "addr4": "198.51.100.1/24"}]}

    async def rows(self, path):
        if "vlan" in path:
            return [{"vlanif": "vlan0.1 [X]", "descr": "altro"}]
        if "leases" in path:
            return [{"address": "192.0.2.150", "hostname": "pc", "hwaddr": "02:00:00:00:00:01"}]
        if "host" in path:
            return [{"ip": "192.0.2.150", "host": "pc", "hwaddr": "02:00:00:00:00:01"}]
        return [dict(x) for x in self.range]

    async def post(self, path, dati=None):
        self.scritture.append(path)
        if "set_range" in path:
            next(x for x in self.range if x["uuid"] == path.rsplit("/", 1)[1]).update(dati["range"])


def test_elenco_e_salvataggio():
    f = Finto()
    lan, altra = sorted(asyncio.run(DHCP(f).elenco()), key=lambda x: x["uuid"])
    assert lan["modificabile"] and lan["attivi"][0]["fisso"] and not altra["modificabile"]
    asyncio.run(DHCP(f).salva("a", "192.0.2.50", "192.0.2.90", "3600"))
    assert f.range[0]["start_addr"] == "192.0.2.50" and f.scritture == ["dnsmasq/settings/set_range/a", "dnsmasq/service/reconfigure"]


def test_non_scrive_i_range_altrui_e_segnala_il_servizio_fermo():
    f = Finto()
    with pytest.raises(ErroreAzione):
        asyncio.run(DHCP(f).salva("b", "198.51.100.30", "198.51.100.40", ""))
    assert f.scritture == []
    with pytest.raises(ErroreAzione):
        asyncio.run(DHCP(Finto("stopped")).salva("a", "192.0.2.50", "192.0.2.90", ""))
