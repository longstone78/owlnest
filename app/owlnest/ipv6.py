"""IPv6 interno (ULA) sulla LAN e sulle VLAN di owlnest: indirizzi privati, niente uscita verso la linea.

OPNsense annuncia il prefisso con durata router 0 (i dispositivi si danno un indirizzo ma non instradano da qui)
e senza DNS. Nessuna regola IPv6 sulle VLAN: restano isolate. Lo stato vero è quello di OPNsense.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging

from .azioni import ErroreAzione, Scrittura
from .vlan import VLAN, firma, sigla

log = logging.getLogger("owlnest.ipv6")


def segno() -> str:
    return f"{firma()} IPv6"


def prefisso_di_casa(mac: str) -> ipaddress.IPv6Network:
    """/48 ULA (RFC 4193) ricavato dal MAC della LAN: sempre lo stesso senza salvarlo (OPNsense, spegnendo, lo cancella)."""
    impronta = hashlib.sha256(f"owlnest ula {mac.lower()}".encode()).digest()
    return ipaddress.ip_network((bytes([0xfd]) + impronta[:5] + bytes(10), 48))


def sottorete(base: ipaddress.IPv6Network, tag: int | None) -> str:
    """Indirizzo del router nella /64 della rete: la VLAN è il numero di sottorete, la LAN lo 0."""
    return f"{base.network_address + ((tag or 0) << 64) + 1}/64"


def _valori(item: dict) -> dict:
    """Campi salvati di un'interfaccia: delle scelte conta quella selezionata."""
    return {k: sorted(a for a, b in v.items() if str(b.get("selected")) == "1") if isinstance(v, dict) else v
            for k, v in item.items() if k not in ("type6", "ipaddrv6", "pending_action", "icon") and not k.startswith("%")}


class IPv6:
    def __init__(self, scr: Scrittura):
        self.scr = scr
        self.vlan = VLAN(scr)

    async def _item(self, ident: str) -> dict:
        return (await self.scr.opn.get(f"interfaces/assignment/get_item/{ident}"))["interface"]

    async def elenco(self) -> list[dict]:
        righe = await self.scr.opn.rows("interfaces/assignment/search_item")
        reti = [("lan", "LAN", None)]
        for v in await self.vlan.elenco():
            i = next((x for x in righe if x.get("descr") == sigla(v["tag"])), None)
            if v["mia"] and i:
                reti.append((i["identifier"], v["nome"], v["tag"]))
        annunci = {r.get("interface") for r in await self.scr.opn.rows("dnsmasq/settings/search_range")
                   if r.get("description") == segno()}
        out = []
        for ident, nome, tag in reti:
            item = await self._item(ident)
            tipo = [a for a, b in (item.get("type6") or {}).items() if a and str(b.get("selected")) == "1"]
            acceso = ident in annunci and tipo == ["staticv6"]
            out.append({"interfaccia": ident, "nome": nome, "tag": tag, "acceso": acceso,
                        "indirizzo": item.get("ipaddrv6") or "", "estraneo": bool(tipo) and not acceso})
        return out

    async def imposta(self, ident: str, acceso: bool) -> dict:
        reti = await self.elenco()
        r = next((x for x in reti if x["interfaccia"] == ident), None)
        if not r:
            raise ErroreAzione("Rete non trovata o non gestita da owlnest")
        if r["estraneo"]:
            raise ErroreAzione("IPv6 di questa rete è impostato in OPNsense: cambialo lì")
        if r["acceso"] == acceso:
            return {"rete": r["nome"]}
        await self.vlan._senza_modifiche_in_sospeso()
        if not acceso:
            await self._spegni(ident)
            return {"rete": r["nome"]}
        mac = next((i.get("macaddr") for i in await self.vlan._interfacce() if i.get("identifier") == "lan"), None)
        if not mac:
            raise ErroreAzione("Non trovo l'interfaccia LAN di OPNsense")
        base = prefisso_di_casa(mac)
        indirizzo = sottorete(base, r["tag"])
        await self._accendi(ident, indirizzo)
        return {"rete": r["nome"], "indirizzo": indirizzo}

    async def _scrivi_item(self, ident: str, tipo: str, indirizzo: str) -> None:
        """Cambia SOLO i campi IPv6 e, prima di applicare, controlla che il resto sia rimasto com'era."""
        prima = _valori(await self._item(ident))
        path = f"interfaces/assignment/set_item/{ident}"
        await self.scr.post(path, {"interface": {"type6": tipo, "ipaddrv6": indirizzo}})
        dopo = _valori(await self._item(ident))
        if dopo != prima:
            diversi = sorted(k for k in prima.keys() | dopo.keys() if prima.get(k) != dopo.get(k))
            raise ErroreAzione(f"OPNsense ha cambiato altro nell'interfaccia ({', '.join(diversi)}): non applico")
        await self.scr.post("interfaces/assignment/reconfigure")

    async def _accendi(self, ident: str, indirizzo: str) -> None:
        post = self.scr.post
        # se qui fallisce non si è applicato niente: ci pensa il ripristino del backup
        await self._scrivi_item(ident, "staticv6", indirizzo)
        try:
            await post("dnsmasq/settings/add_range", {"range": {
                "interface": ident, "constructor": ident, "start_addr": "::", "prefix_len": "64", "ra_mode": "ra-only",
                "ra_router_lifetime": "0", "description": segno()}})
            # opzione 23 vuota: niente DNS negli annunci (il DNS di casa ascolta solo in IPv4)
            await post("dnsmasq/settings/add_option", {"option": {"type": "set", "option6": "23", "interface": ident,
                                                                  "value": "", "description": segno()}})
            await post("dnsmasq/service/reconfigure")
            if (await self.scr.opn.get("dnsmasq/service/status")).get("status") != "running":
                raise ErroreAzione("Il servizio DHCP non è ripartito")
        except Exception:  # il ripristino del backup non riapplica le interfacce: si toglie qui
            await self._spegni(ident)
            raise

    async def _spegni(self, ident: str) -> None:
        for tipo in ("range", "option"):
            for x in await self.scr.opn.rows(f"dnsmasq/settings/search_{tipo}"):
                if x.get("interface") == ident and x.get("description") == segno():
                    await self.scr.post(f"dnsmasq/settings/del_{tipo}/{x['uuid']}")
        await self.scr.post("dnsmasq/service/reconfigure")
        await self._scrivi_item(ident, "", "")
