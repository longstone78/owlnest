import asyncio

import pytest

from owlnest.azioni import ErroreAzione
from owlnest.servizi import VPN

UUID = "0" * 8 + "-0000-0000-0000-" + "0" * 12


class Finto:
    """OPNsense in memoria; con `perde` il salvataggio stacca il peer dal server."""

    def __init__(self, perde=False):
        self.perde, self.opn, self.post_fatti = perde, self, []
        self.c = {"uuid": UUID, "enabled": "1", "name": "pc", "pubkey": "vecchia", "tunneladdress": "10.9.0.2/32",
                  "serveraddress": "vpn.example", "serverport": "51820", "servers": "S", "keepalive": ""}

    async def rows(self, path):
        if "server" in path:
            return [{"uuid": "S", "name": "wg", "enabled": "1", "port": "51820", "tunneladdress": "10.9.0.1/24",
                     "peer_dns": "10.9.0.1", "pubkey": "srvpub"}]
        return [dict(self.c)]

    async def get(self, path):
        return {"psk": "nuovapsk"} if path.endswith("psk") else {"pubkey": "nuovapub", "privkey": "nuovapriv"}

    async def post(self, path, dati=None):
        self.post_fatti.append(path)
        if "set_client" in path:
            self.c.update(dati["client"])
            if self.perde:
                self.c["servers"] = ""


def test_nuovo_file_cambia_solo_le_chiavi():
    f = Finto()
    r = asyncio.run(VPN(f).rigenera(UUID, False, "192.0.2.1/24"))
    assert f.c["pubkey"] == "nuovapub" and f.c["tunneladdress"] == "10.9.0.2/32" and f.c["servers"] == "S"
    assert "nuovapriv" in r["_conf"] and "10.9.0.2/32" in r["_conf"] and "0.0.0.0/0" not in r["_conf"]
    assert f.post_fatti[-1] == "wireguard/service/reconfigure"


def test_nuovo_file_si_ferma_se_opnsense_perde_un_campo():
    f = Finto(perde=True)
    with pytest.raises(ErroreAzione):
        asyncio.run(VPN(f).rigenera(UUID, True, "192.0.2.1/24"))
    assert "wireguard/service/reconfigure" not in f.post_fatti
