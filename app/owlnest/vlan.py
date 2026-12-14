"""VLAN su OPNsense per le reti Wi‑Fi: interfaccia, DHCP e firewall (solo Internet, niente rete di casa).

L'utente API può modificare tutte le interfacce, LAN e WAN comprese: il limite sta qui. owlnest tocca solo
ciò che porta la sua firma (VLAN "owlnest <nome>", interfaccia "OWL<tag>", regole "owlnest VLAN <tag>:").
La rimozione ritrova gli oggetti da quella firma, quindi pulisce anche una creazione interrotta a metà.
"""
from __future__ import annotations

import ipaddress
import logging

from . import config
from .azioni import ErroreAzione, Scrittura

log = logging.getLogger("owlnest.vlan")
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def firma() -> str:
    return config.ident()


def sigla(tag: int) -> str:
    """Nome dell'interfaccia: OPNsense vuole solo lettere e cifre."""
    return f"OWL{tag}"


def controlla_rete(tag, nome: str, rete: str, occupate: list[str], tag_usati: list[int]) -> tuple[int, str, ipaddress.IPv4Network]:
    try:
        tag = int(tag)
    except (TypeError, ValueError) as e:
        raise ErroreAzione("La VLAN è un numero da 2 a 4094") from e
    if not 2 <= tag <= 4094:
        raise ErroreAzione("La VLAN è un numero da 2 a 4094")
    if tag in tag_usati:
        raise ErroreAzione(f"La VLAN {tag} esiste già su OPNsense")
    nome = str(nome or "").strip()
    if not 1 <= len(nome) <= 32 or not nome.isprintable():
        raise ErroreAzione("Dai un nome alla VLAN (al massimo 32 caratteri)")
    try:
        n = ipaddress.ip_network(str(rete).strip())
    except ValueError as e:
        raise ErroreAzione("Scrivi la sottorete così: 192.168.60.0/24") from e
    if n.version != 4 or n.prefixlen != 24 or not any(n.subnet_of(ipaddress.ip_network(p)) for p in PRIVATE):
        raise ErroreAzione("Serve una sottorete privata /24, per esempio 192.168.60.0/24")
    for o in occupate:
        if o and n.overlaps(ipaddress.ip_network(o, strict=False)):
            raise ErroreAzione(f"La sottorete {n} si sovrappone a {o}, già in uso")
    return tag, nome, n


class VLAN:
    def __init__(self, scr: Scrittura):
        self.scr = scr

    async def _righe(self, path: str) -> list[dict]:
        return await self.scr.opn.rows(path)

    async def _interfacce(self) -> list[dict]:
        return (await self.scr.opn.get("interfaces/overview/interfaces_info")).get("rows", [])

    async def elenco(self) -> list[dict]:
        interfacce = {i.get("device"): i for i in await self._interfacce() if i.get("identifier")}
        out = []
        for v in await self._righe("interfaces/vlan_settings/search_item"):
            dev = str(v.get("vlanif") or "").split(" ")[0]
            i = interfacce.get(dev) or {}
            descr = v.get("descr") or ""
            mia = descr.startswith(firma() + " ")
            out.append({"tag": int(v["tag"]), "nome": descr.removeprefix(firma() + " ") if mia else (i.get("description") or descr),
                        "indirizzo": i.get("addr4") or "", "mia": mia})
        return sorted(out, key=lambda x: x["tag"])

    async def _occupate(self) -> list[str]:
        occupate = [i.get("addr4") for i in await self._interfacce()]
        for s in await self._righe("wireguard/server/search_server"):
            occupate += [x.strip() for x in str(s.get("tunneladdress") or "").split(",")]
        return [o for o in occupate if o]

    async def _senza_modifiche_in_sospeso(self) -> None:
        # "reconfigure" applicherebbe anche le modifiche lasciate a metà dalla GUI di OPNsense
        if any(x.get("pending_action") for x in await self._righe("interfaces/assignment/search_item")):
            raise ErroreAzione("Ci sono interfacce con modifiche non applicate in OPNsense: applicale o annullale prima")

    async def _ascolto_dhcp(self) -> list[str]:
        d = (await self.scr.opn.get("dnsmasq/settings/get"))["dnsmasq"]
        return [k for k, v in (d.get("interface") or {}).items() if str(v.get("selected")) == "1"]

    async def crea(self, tag, nome: str, rete: str, annota=lambda passo: None) -> dict:
        tag, nome, n = controlla_rete(tag, nome, rete, await self._occupate(), [v["tag"] for v in await self.elenco()])
        await self._senza_modifiche_in_sospeso()
        lan = next((i for i in await self._interfacce() if i.get("identifier") == "lan"), None)
        if not lan or not lan.get("addr4"):
            raise ErroreAzione("Non trovo l'interfaccia LAN di OPNsense")
        dns = lan["addr4"].split("/")[0]  # AdGuard ascolta solo sull'indirizzo LAN
        gateway = str(n.network_address + 1)
        try:
            await self._monta(tag, nome, n, gateway, lan["device"], dns, annota)
        except Exception:
            try:
                await self._smonta(tag)
            except Exception as e:  # va detto chiaramente: resta qualcosa a metà
                raise ErroreAzione(f"Creazione fallita e pulizia incompleta della VLAN {tag}: {e}") from e
            raise
        return {"tag": tag, "indirizzo": f"{gateway}/24"}

    async def _monta(self, tag, nome, n, gateway, genitore, dns, annota) -> None:
        post = self.scr.post
        await post("interfaces/vlan_settings/add_item", {"vlan": {"if": genitore, "tag": str(tag), "pcp": "0",
                                                                  "descr": f"{firma()} {nome}"}})
        await post("interfaces/vlan_settings/reconfigure")
        annota("VLAN creata")
        v = next(x for x in await self._righe("interfaces/vlan_settings/search_item") if str(x.get("tag")) == str(tag))
        dev = str(v["vlanif"]).split(" ")[0]

        await post("interfaces/assignment/add_item", {"interface": {
            "if": dev, "descr": sigla(tag), "enable": "1", "lock": "0", "type4": "staticv4", "ipaddr": f"{gateway}/24",
            "blockpriv": "0", "blockbogons": "0"}})
        await post("interfaces/assignment/reconfigure")
        i = next((x for x in await self._righe("interfaces/assignment/search_item") if x.get("if") == dev), None)
        if not i:
            raise ErroreAzione("OPNsense non ha assegnato l'interfaccia")
        ident = i["identifier"]
        annota(f"interfaccia {ident}")

        ascolto = await self._ascolto_dhcp()
        if ascolto and ident not in ascolto:  # lista vuota = tutte le interfacce
            await post("dnsmasq/settings/set", {"dnsmasq": {"interface": ",".join(ascolto + [ident])}})
        base = str(n.network_address).rsplit(".", 1)[0]
        await post("dnsmasq/settings/add_range", {"range": {"interface": ident, "start_addr": f"{base}.100",
                                                            "end_addr": f"{base}.199"}})
        await post("dnsmasq/settings/add_option", {"option": {"type": "set", "option": "6", "interface": ident, "value": dns,
                                                              "description": f"{firma()} VLAN {tag}"}})
        await post("dnsmasq/service/reconfigure")
        annota("DHCP")

        alias = f"{firma()}_reti_private"
        if not any(a.get("name") == alias for a in await self._righe("firewall/alias/search_item")):
            await post("firewall/alias/add_item", {"alias": {"enabled": "1", "name": alias, "type": "network",
                                                             "content": "\n".join(PRIVATE), "description": firma()}})
            await post("firewall/alias/reconfigure")
        base_regola = {"enabled": "1", "quick": "1", "interface": ident, "direction": "in", "ipprotocol": "inet",
                       "source_net": ident}
        regole = (
            ("DNS", {"action": "pass", "protocol": "TCP/UDP", "destination_net": dns, "destination_port": "53"}),
            ("niente accesso al router", {"action": "block", "protocol": "any", "destination_net": "(self)"}),
            ("niente reti private", {"action": "block", "protocol": "any", "destination_net": alias}),
            ("Internet", {"action": "pass", "protocol": "any", "destination_net": "any"}),
        )
        for k, (che, r) in enumerate(regole):
            await post("firewall/filter/add_rule", {"rule": {**base_regola, **r, "sequence": str(100 + k),
                                                             "description": f"{firma()} VLAN {tag}: {che}"}})
        await post("firewall/filter/apply")
        annota("regole firewall")

    async def elimina(self, tag: int) -> dict:
        v = next((x for x in await self.elenco() if x["tag"] == tag), None)
        if not v:
            raise ErroreAzione("VLAN non trovata")
        if not v["mia"]:
            raise ErroreAzione("Questa VLAN non è stata creata da owlnest: toglila da OPNsense")
        await self._senza_modifiche_in_sospeso()
        await self._smonta(tag)
        return {"tag": tag}

    async def _smonta(self, tag: int) -> None:
        """Ordine inverso: regole, DHCP, interfaccia, VLAN. Tocca solo oggetti con la firma di owlnest."""
        post = self.scr.post
        regole = [r for r in await self._righe("firewall/filter/search_rule")
                  if str(r.get("description") or "").startswith(f"{firma()} VLAN {tag}:")]
        for r in regole:
            await post(f"firewall/filter/del_rule/{r['uuid']}")
        if regole:
            await post("firewall/filter/apply")

        v = next((x for x in await self._righe("interfaces/vlan_settings/search_item")
                  if str(x.get("tag")) == str(tag) and str(x.get("descr") or "").startswith(firma() + " ")), None)
        dev = str(v["vlanif"]).split(" ")[0] if v else None
        i = next((x for x in await self._righe("interfaces/assignment/search_item")
                  if x.get("descr") == sigla(tag) and x.get("identifier") not in ("lan", "wan")
                  and (dev is None or x.get("if") == dev)), None)
        if i:
            ident = i["identifier"]
            for tipo in ("range", "option"):
                for x in await self._righe(f"dnsmasq/settings/search_{tipo}"):
                    if x.get("interface") == ident:
                        await post(f"dnsmasq/settings/del_{tipo}/{x['uuid']}")
            ascolto = await self._ascolto_dhcp()
            if ident in ascolto and len(ascolto) > 1:
                await post("dnsmasq/settings/set", {"dnsmasq": {"interface": ",".join(x for x in ascolto if x != ident)}})
            await post("dnsmasq/service/reconfigure")
            await post(f"interfaces/assignment/del_item/{ident}")
            await post("interfaces/assignment/reconfigure")
        if v:
            await post(f"interfaces/vlan_settings/del_item/{v['uuid']}")
            await post("interfaces/vlan_settings/reconfigure")

        # l'alias serve finché resta almeno una regola di owlnest che blocca le reti private
        if not any(str(r.get("description") or "").startswith(f"{firma()} VLAN ")
                   for r in await self._righe("firewall/filter/search_rule")):
            for a in await self._righe("firewall/alias/search_item"):
                if a.get("name") == f"{firma()}_reti_private":
                    await post(f"firewall/alias/del_item/{a['uuid']}")
                    await post("firewall/alias/reconfigure")
