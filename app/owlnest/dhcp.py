"""Range DHCP di Dnsmasq su OPNsense: si leggono tutti, si cambiano solo LAN e VLAN create da owlnest.

Un range sbagliato non fa fallire il controllo di salute (ora e DNS): la validazione sta qui.
"""
from __future__ import annotations

import ipaddress

import httpx

from .azioni import ErroreAzione, Scrittura
from .vlan import firma

DURATA_MIN, DURATA_MAX = 120, 31_536_000  # secondi; dnsmasq non scende sotto 2 minuti


def controlla_range(inizio, fine, durata, addr4: str) -> dict:
    rete = ipaddress.ip_interface(addr4)
    try:
        a, b = (ipaddress.IPv4Address(str(x).strip()) for x in (inizio, fine))
    except ValueError as e:
        raise ErroreAzione("Scrivi inizio e fine come indirizzi IP") from e
    for x in (a, b):
        if x not in rete.network or x in (rete.network.network_address, rete.network.broadcast_address):
            raise ErroreAzione(f"Il range deve stare nella sottorete {rete.network}")
    if a > b:
        raise ErroreAzione("L'inizio del range viene dopo la fine")
    if a <= rete.ip <= b:
        raise ErroreAzione(f"Il range non può contenere l'indirizzo del router ({rete.ip})")
    durata = str(durata if durata is not None else "").strip()
    if durata and durata != "0" and not (durata.isdigit() and DURATA_MIN <= int(durata) <= DURATA_MAX):
        raise ErroreAzione("La durata va da 2 minuti a 1 anno (vuota: quella standard; 0: non scade)")
    return {"start_addr": str(a), "end_addr": str(b), "lease_time": durata}


def _dentro(ip: str, rete) -> bool:
    try:
        return ipaddress.ip_address(ip) in rete
    except ValueError:
        return False


class DHCP:
    def __init__(self, scr: Scrittura):
        self.scr = scr

    async def elenco(self) -> list[dict]:
        opn = self.scr.opn
        interfacce = {i["identifier"]: i for i in (await opn.get("interfaces/overview/interfaces_info")).get("rows", [])
                      if i.get("identifier")}
        try:
            mie = {str(v.get("vlanif")).split(" ")[0] for v in await opn.rows("interfaces/vlan_settings/search_item")
                   if str(v.get("descr") or "").startswith(firma() + " ")}
        except httpx.HTTPStatusError:  # senza privilegio VLAN resta modificabile solo la LAN
            mie = set()
        leases = await opn.rows("dnsmasq/leases/search")
        hosts = await opn.rows("dnsmasq/settings/search_host")
        out = []
        for r in await opn.rows("dnsmasq/settings/search_range"):
            ident = r.get("interface")
            i = interfacce.get(ident) or {}
            if ident == "wan" or not i.get("addr4") or "." not in str(r.get("start_addr") or ""):
                continue
            rete = ipaddress.ip_interface(i["addr4"]).network
            fissi = [{"ip": ip, "nome": h.get("host") or "", "mac": h.get("hwaddr") or ""}
                     for h in hosts for ip in str(h.get("ip") or "").split(",") if _dentro(ip, rete)]
            riservati = {f["ip"] for f in fissi}
            attivi = [{"ip": x["address"], "nome": x.get("hostname") or "", "mac": x.get("hwaddr") or "",
                       "fisso": x["address"] in riservati} for x in leases if _dentro(str(x.get("address")), rete)]
            out.append({
                "uuid": r["uuid"], "interfaccia": ident, "nome": i.get("description") or r.get("%interface") or ident,
                "indirizzo": i["addr4"], "inizio": r["start_addr"], "fine": r.get("end_addr") or "",
                "durata": str(r.get("lease_time") or ""), "modificabile": ident == "lan" or i.get("device") in mie,
                "attivi": sorted(attivi, key=lambda x: ipaddress.ip_address(x["ip"])),
                "fissi": sorted(fissi, key=lambda x: ipaddress.ip_address(x["ip"])),
            })
        return sorted(out, key=lambda x: (x["interfaccia"] != "lan", x["nome"]))

    async def salva(self, uuid: str, inizio, fine, durata) -> dict:
        r = next((x for x in await self.elenco() if x["uuid"] == uuid), None)
        if not r:
            raise ErroreAzione("Range DHCP non trovato")
        if not r["modificabile"]:
            raise ErroreAzione("Questo range non è di owlnest: cambialo da OPNsense")
        dati = controlla_range(inizio, fine, durata, r["indirizzo"])
        await self.scr.post(f"dnsmasq/settings/set_range/{uuid}", {"range": dati})
        await self.scr.post("dnsmasq/service/reconfigure")
        letto = next((x for x in await self.scr.opn.rows("dnsmasq/settings/search_range") if x.get("uuid") == uuid), {})
        if any(str(letto.get(k) or "") != v for k, v in dati.items()):
            raise ErroreAzione("OPNsense non ha salvato il range come richiesto")
        if (await self.scr.opn.get("dnsmasq/service/status")).get("status") != "running":
            raise ErroreAzione("Il servizio DHCP non è ripartito")
        return {"interfaccia": r["interfaccia"], **dati}
