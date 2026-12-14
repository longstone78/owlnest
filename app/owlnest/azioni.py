"""Modifiche a OPNsense (fase 2), sempre dentro una rete di sicurezza.

Ogni azione: annota l'ultima revisione di config.xml → modifica → applica → controlla che
OPNsense e il DNS di casa rispondano → se il controllo fallisce, torna alla revisione annotata
e riapplica alias, regole e Dnsmasq.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
import unicodedata

from . import config
from .sources import OPNsense

log = logging.getLogger("owlnest.azioni")

ALIAS_BLOCCATI = f"{config.ident_var()}_bloccati"
DESCR_REGOLA = f"{config.ident()}: dispositivi bloccati (niente Internet, LAN sì)"
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


class ErroreAzione(Exception):
    pass


def valida_mac(mac: str) -> str:
    mac = (mac or "").strip().lower()
    if not MAC_RE.match(mac):
        raise ErroreAzione("MAC non valido")
    return mac


def valida_nome_libero(nome: str) -> str:
    """Nome mostrato nel pannello: qualsiasi testo stampabile, fino a 63 caratteri."""
    nome = " ".join((nome or "").split())
    if not 1 <= len(nome) <= 63 or not nome.isprintable():
        raise ErroreAzione("Nome: da 1 a 63 caratteri")
    return nome


def nome_dns(nome: str, usati: set[str]) -> str:
    """Nome DNS ricavato dal nome libero ("Tivù sala" -> "Tivu-sala"), con -2, -3 se è già preso."""
    ascii_ = unicodedata.normalize("NFKD", nome).encode("ascii", "ignore").decode()
    base = re.sub(r"[^A-Za-z0-9]+", "-", ascii_).strip("-")[:63].rstrip("-")
    if not base:
        raise ErroreAzione("Il nome deve contenere almeno una lettera o una cifra")
    usati = {u.lower() for u in usati}
    scelto, n = base, 1
    while scelto.lower() in usati:
        n += 1
        scelto = f"{base[:60].rstrip('-')}-{n}"
    return scelto


def nome_host(richiesto: str, hosts: list[dict], mac: str, libero: str) -> str:
    """Nome DNS da scrivere in Dnsmasq. Cambiare il nome nel pannello non deve rompere chi usa il
    nome di rete: vale quello chiesto, poi quello che l'host ha già; si ricava solo per un host nuovo."""
    mio = next((h.get("host") for h in hosts if (h.get("hwaddr") or "").lower() == mac and h.get("host")), "")
    richiesto = (richiesto or "").strip()
    if mio and richiesto in ("", mio):
        return mio
    return nome_dns(richiesto or libero, {h.get("host") or "" for h in hosts if (h.get("hwaddr") or "").lower() != mac})


def valida_ip_lan(ip: str, rete_lan: str) -> str:
    try:
        a = ipaddress.ip_address((ip or "").strip())
        rete = ipaddress.ip_network(rete_lan, strict=False)
    except ValueError as e:
        raise ErroreAzione("IP non valido") from e
    if a not in rete or a in (rete.network_address, rete.broadcast_address):
        raise ErroreAzione(f"L'IP deve essere nella rete di casa {rete}")
    return str(a)


class Scrittura:
    def __init__(self, opn: OPNsense, dns_prova: str = "opnsense.home.arpa"):
        self.opn = opn
        self.dns_prova = dns_prova
        self._lock = asyncio.Lock()  # una modifica alla volta

    async def post(self, path: str, dati: dict | None = None) -> dict:
        r = await self.opn.c.post(path, json=dati or {})
        r.raise_for_status()
        d = r.json()
        if isinstance(d, dict) and (d.get("result") == "failed" or d.get("status") == "failed"):
            raise ErroreAzione(f"OPNsense ha rifiutato {path}: {d.get('validations') or d}")
        return d

    # --- rete di sicurezza -------------------------------------------------
    async def ultima_revisione(self) -> str:
        items = (await self.opn.get("core/backup/backups/this")).get("items", [])
        if not items:
            raise ErroreAzione("Nessuna revisione di config.xml: modifica annullata per sicurezza")
        return max(items, key=lambda x: float(x["time"]))["id"]

    async def controllo_salute(self) -> None:
        await self.opn.get("diagnostics/system/system_time")
        loop = asyncio.get_running_loop()
        for tentativo in range(3):
            try:
                await asyncio.wait_for(loop.getaddrinfo(self.dns_prova, 443, type=socket.SOCK_STREAM), 5)
                return
            except (OSError, asyncio.TimeoutError):
                await asyncio.sleep(2)
        raise ErroreAzione("il DNS di casa non risponde dopo la modifica")

    async def riapplica(self) -> None:
        await self.post("firewall/alias/reconfigure")
        await self.post("firewall/filter/apply")
        await self.post("firewall/d_nat/apply")
        await self.post("dnsmasq/service/reconfigure")
        await self.post("wireguard/service/reconfigure")

    async def in_sicurezza(self, descrizione: str, fn) -> dict:
        """Esegue fn() con backup e annullamento automatico. Ritorna {esito, revisione, ...}."""
        async with self._lock:
            rev = await self.ultima_revisione()
            try:
                extra = await fn() or {}
                await self.controllo_salute()
                return {"esito": "ok", "revisione_prima": rev, **extra}
            except Exception as e:
                log.error("%s fallita: %s: torno a %s", descrizione, e, rev)
                try:
                    await self.post(f"core/backup/revert_backup/{rev}")
                    await self.riapplica()
                    await self.controllo_salute()
                    annullo = "configurazione precedente ripristinata"
                except Exception as e2:  # caso peggiore: va detto chiaramente
                    annullo = f"RIPRISTINO FALLITO ({e2}): ripristina a mano {rev} da Sistema → Cronologia configurazione"
                raise ErroreAzione(f"{e} ({annullo})") from e

    # --- Dnsmasq: nome e IP fisso ----------------------------------------
    async def _host_per_mac(self, mac: str) -> dict | None:
        for h in await self.opn.rows("dnsmasq/settings/search_host"):
            if (h.get("hwaddr") or "").lower() == mac:
                return h
        return None

    async def imposta_host(self, mac: str, nome: str, ip: str | None) -> dict:
        """Crea o aggiorna l'host Dnsmasq del MAC: nome (DNS) e, se dato, IP fisso (prenotazione DHCP)."""
        h = await self._host_per_mac(mac)
        dati = {"host": nome, "hwaddr": mac, "ip": ip or "", "descr": f"gestito da {config.ident()}"}
        if h:
            await self.post(f"dnsmasq/settings/set_host/{h['uuid']}", {"host": dati})
        else:
            await self.post("dnsmasq/settings/add_host", {"host": dati})
        await self.post("dnsmasq/service/reconfigure")
        return {"host": dati}

    # --- blocco Internet --------------------------------------------------
    async def uuid_alias(self) -> str | None:
        r = await self.opn.get(f"firewall/alias/get_alias_u_u_i_d/{ALIAS_BLOCCATI}")
        return r.get("uuid") if isinstance(r, dict) else None

    async def contenuto_alias(self) -> list[str]:
        u = await self.uuid_alias()
        if not u:
            raise ErroreAzione(f"alias {ALIAS_BLOCCATI} mancante: lancia la preparazione")
        a = (await self.opn.get(f"firewall/alias/get_item/{u}"))["alias"]
        return [k for k, v in a["content"].items() if k and v.get("selected")]

    async def imposta_alias(self, ips: list[str]) -> None:
        u = await self.uuid_alias()
        await self.post(f"firewall/alias/set_item/{u}", {"alias": {"content": "\n".join(sorted(set(ips)))}})
        await self.post("firewall/alias/reconfigure")

    async def chiudi_connessioni(self, ip: str) -> int:
        r = await self.opn.c.post("diagnostics/firewall/kill_states", data={"filter": ip})
        r.raise_for_status()
        return int(r.json().get("dropped_states") or 0)

    # --- preparazione una tantum -----------------------------------------
    async def prepara(self) -> list[str]:
        fatto = []
        if not await self.uuid_alias():
            await self.post("firewall/alias/add_item", {"alias": {
                "enabled": "1", "name": ALIAS_BLOCCATI, "type": "host", "content": "",
                "description": f"{config.ident()}: IP dei dispositivi senza Internet (gestito da {config.ident()})"}})
            await self.post("firewall/alias/reconfigure")
            fatto.append("alias creato")
        regole = await self.opn.rows("firewall/filter/search_rule")
        if not any(r.get("description") == DESCR_REGOLA for r in regole):
            await self.post("firewall/filter/add_rule", {"rule": {
                "enabled": "1", "sequence": "1", "action": "block", "quick": "1", "interface": "lan",
                "direction": "in", "ipprotocol": "inet", "protocol": "any",
                "source_net": ALIAS_BLOCCATI, "destination_net": "lan", "destination_not": "1",
                "log": "1", "description": DESCR_REGOLA}})
            await self.post("firewall/filter/apply")
            fatto.append("regola creata")
        return fatto
