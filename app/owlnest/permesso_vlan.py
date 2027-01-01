"""Il permesso di cambiare le VLAN delle porte, portato agli access point da OpenWISP: niente SSH, niente password.

L'utente di owlnest sugli AP nasce senza il permesso di scrivere la rete. rpcd rilegge i file dei permessi a ogni login:
basta un file in piu', consegnato da un template "<ident> VLAN", che allarga il gruppo "<ident>-act" che l'utente ha gia'.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import config, reti
from .azioni import ErroreAzione

ATTESA = 180   # secondi: l'agente di OpenWISP controlla da solo ogni 2 minuti


def nome_template() -> str:
    return f"{config.ident()} VLAN"


def costruisci() -> dict:
    """Il file dei permessi, preso dal gruppo <ident>-vlan dell'ACL, e l'interfaccia che OpenWISP usa per l'indirizzo dell'AP:
    con le VLAN accese l'indirizzo passa da br-lan a br-lan.1, il nome di rete "lan" vale in tutti e due i casi."""
    acl = json.loads(config.adatta((Path(__file__).parent / "owlnest.acl.json").read_text()))
    ident = config.ident()
    return {"files": [{"path": f"/usr/share/rpcd/acl.d/{ident}-vlan.json", "mode": "0644",
                       "contents": json.dumps({f"{ident}-act": acl[f"{ident}-vlan"]}, indent=1) + "\n"}],
            "openwisp": [{"config_name": "controller", "config_value": "http", "management_interface": "lan"}]}


async def consegna(ow, device_id: str, ip: str) -> None:
    """Crea o aggiorna il template e lo assegna all'AP. Se e' gia' tutto a posto non scrive niente."""
    r = await ow.c.get(f"controller/device/{device_id}/")
    r.raise_for_status()
    d = r.json()
    if d.get("management_ip") not in (None, "", ip):
        raise ErroreAzione("OpenWISP raggiunge questo access point da un'altra interfaccia: il permesso va dato a mano")
    await consegna_template(ow, device_id, nome_template(), costruisci())


async def consegna_template(ow, device_id: str, nome: str, voluto: dict) -> None:
    """Crea o aggiorna il template "nome" e lo assegna all'AP, lasciando gli altri. Se e' gia' tutto a posto non scrive niente."""
    t = next((x for x in await ow._tutti("controller/template/") if x.get("name") == nome), None)
    if t is None:
        r = await ow.c.get(f"controller/device/{device_id}/")
        r.raise_for_status()
        r = await ow.c.post("controller/template/", json={
            "name": nome, "organization": r.json()["organization"], "type": "generic", "backend": "netjsonconfig.OpenWrt",
            "default": False, "required": False, "config": voluto, "default_values": {}})
        if r.status_code >= 400:
            raise ErroreAzione(f"OpenWISP ha rifiutato il template {nome} (errore {r.status_code})")
        t = r.json()
    elif t.get("config") != voluto:
        await ow.imposta_config_template(t["id"], voluto)
    await reti.assegna(ow, device_id, t["id"], True)
