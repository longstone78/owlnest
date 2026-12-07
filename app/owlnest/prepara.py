"""Preparazione una tantum su OPNsense: alias owlnest_bloccati e regola di blocco. Idempotente.
Uso: docker compose run --rm owlnest python -m owlnest.prepara
"""
import asyncio
import os

from . import config
from .azioni import Scrittura
from .sources import OPNsense


async def main():
    e = os.environ
    s = Scrittura(OPNsense(e["OPNSENSE_URL"], e["OPNSENSE_KEY"], e["OPNSENSE_SECRET"], config.opnsense_ca()), config.dns_prova())
    r = await s.in_sicurezza("preparazione", lambda: _fn(s))
    print(r)


async def _fn(s):
    return {"fatto": await s.prepara()}

asyncio.run(main())
