"""Una password diversa per ogni access point, per l'utente che owlnest usa li'.

Un AP nuovo nasce gia' con la sua (main.api_ap_nuovo). A quelli che hanno ancora quella comune del .env la cambia passo(), da solo:
un template OpenWISP porta all'AP uno script che cambia SOLO la password di quell'utente, e il permesso di lanciarlo.
La password nuova si salva prima di mandarla all'AP e finche' non funziona vale la vecchia: un'interruzione non chiude fuori owlnest.
"""
from __future__ import annotations

import json
import secrets
from pathlib import Path

from . import config, permesso_vlan, promemoria


def file() -> Path:
    return Path(config.db()).parent / "ap_password.json"


def nuova() -> str:
    return secrets.token_hex(16)   # solo lettere e cifre: passa cosi' com'e' da shell e uci


def leggi() -> dict[str, str]:
    """{nome interno dell'AP: password}. Un file illeggibile solleva: scriverci sopra farebbe perdere gli accessi."""
    try:
        v = json.loads(file().read_text())
    except FileNotFoundError:
        return {}
    if not isinstance(v, dict):
        raise ValueError("ap_password.json: formato inatteso")
    return v


def salva(nome: str, password: str) -> None:
    promemoria.scrivi(file(), {**leggi(), nome: password})


def percorso_script() -> str:
    return f"/etc/{config.ident()}/password.sh"


def costruisci(utente: str) -> dict:
    """Lo script e il permesso. Il permesso allarga il gruppo -read, che hanno tutti gli AP, anche quelli in sola lettura."""
    if not utente.replace("_", "").replace("-", "").isalnum():
        raise ValueError("UBUS_HUB_USER: lettere, cifre, '-' e '_'")
    ident, sh = config.ident(), percorso_script()
    script = f"""#!/bin/sh
# {ident}: cambia la password dell'utente {utente} di rpcd, e nient'altro. Uso: password.sh <almeno 20 lettere e cifre>
case "$1" in ""|*[!A-Za-z0-9]*) echo "password non valida" >&2; exit 2;; esac
[ ${{#1}} -ge 20 ] || {{ echo "password troppo corta" >&2; exit 2; }}
H=$(uhttpd -m "$1")
S=$(uci -q show rpcd | sed -n "s/^rpcd\\.\\([^.]*\\)\\.username='{utente}'$/\\1/p")
[ -n "$H" ] && [ -n "$S" ] || {{ echo "utente non trovato" >&2; exit 1; }}
for s in $S; do uci set "rpcd.$s.password=$H" || exit 1; done
uci commit rpcd
"""
    acl = {f"{ident}-read": {"description": f"{ident}: cambia la propria password",
                             "read": {"ubus": {"file": ["exec"]}, "file": {sh: ["exec"]}}}}
    return {"files": [{"path": sh, "mode": "0755", "contents": script},
                      {"path": f"/usr/share/rpcd/acl.d/{ident}-password.json", "mode": "0644", "contents": json.dumps(acl, indent=1) + "\n"}]}


async def passo(ap, ow, device_id: str | None) -> bool:
    """Un tentativo per un AP raggiungibile. True se l'AP ha adesso la sua password; False se bisogna riprovare piu' tardi."""
    propria = leggi().get(ap.nome)
    if propria and ap.password == propria:
        return True
    if not propria:
        if not (ow and device_id):
            return False
        propria = nuova()
        salva(ap.nome, propria)
    if not await ap.accetta(propria):
        if not (ow and device_id):
            return False
        await permesso_vlan.consegna_template(ow, device_id, f"{config.ident()} Password", costruisci(ap.user))
        ap.riserva = propria   # da qui in poi l'AP puo' averla gia' presa, anche se la risposta si perde
        if not await ap.esegui_script(percorso_script(), propria) or not await ap.accetta(propria):
            return False   # l'agente di OpenWISP passa ogni 2 minuti
    ap.riserva, ap.password, ap.sid = ap.password, propria, None
    return True
