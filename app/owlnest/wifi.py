"""Fase 3: Wi‑Fi centralizzato (gruppo OpenWISP) e azioni istantanee sugli AP (ubus).

Regola: le impostazioni persistenti (SSID, password) vivono nel gruppo OpenWISP "owlnest Wi-Fi",
il cui template genera le reti owlnest2g/owlnest5g su ogni AP del gruppo. ubus serve solo per
azioni che non lasciano traccia nella configurazione (disconnetti, sposta, scansione, riavvio).
"""
from __future__ import annotations

import re
from collections import Counter

from . import config
from .azioni import ErroreAzione

GRUPPO_WIFI = config.ow_gruppo_wifi()
# ASCII stampabile senza virgolette, backslash e graffe (i valori finiscono in un template Jinja di OpenWISP).
_VIETATI = set("\"'\\{}`$")


def _stampabile(v: str) -> bool:
    return all(32 <= ord(c) < 127 and c not in _VIETATI for c in v)


def valida_ssid(v: str) -> str:
    v = (v or "").strip()
    if not 1 <= len(v) <= 32 or not _stampabile(v):
        raise ErroreAzione("Nome della rete: da 1 a 32 caratteri, senza accenti, virgolette, \\ { } ` $")
    return v


def valida_chiave(v: str) -> str:
    v = v or ""
    if not 8 <= len(v) <= 63 or not _stampabile(v) or v != v.strip():
        raise ErroreAzione("Password Wi‑Fi: da 8 a 63 caratteri, senza accenti, virgolette, \\ { } ` $ né spazi all'inizio o alla fine")
    return v


def qr_wifi(ssid: str, chiave: str) -> str:
    """Testo del QR standard per unirsi a una rete Wi‑Fi (Android e iOS lo leggono dalla fotocamera)."""
    e = lambda s: re.sub(r'([\\;,:"])', r"\\\1", s)  # noqa: E731
    return f"WIFI:T:WPA;S:{e(ssid)};P:{e(chiave)};;"


CANALI_24 = (1, 6, 11)


def riassumi_scansione(reti: list[dict], banda: str, propri: set[str] = frozenset()) -> dict:
    """Conta le reti vicine per canale (escluse le nostre) e suggerisce il canale più libero.

    Su 2,4 GHz conta anche le reti sui canali adiacenti (±4 si sovrappongono) e consiglia tra 1, 6, 11.
    """
    num = 2 if banda.startswith("2") else int(banda[0]) if banda[:1].isdigit() else None
    vicine = [r for r in reti if (r.get("bssid") or "").lower() not in propri and r.get("channel")
              and (num is None or r.get("band") in (None, num))]  # la scansione vede anche le altre bande
    per_canale = Counter(int(r["channel"]) for r in vicine)
    if banda.startswith("2"):
        peso = {c: sum(n * (1.0 if abs(c - k) == 0 else 0.5) for k, n in per_canale.items() if abs(c - k) < 5)
                for c in CANALI_24}
        consigliato = min(CANALI_24, key=lambda c: (peso[c], c))
    else:
        candidati = sorted(set(per_canale) | {36, 44, 100, 149}) if per_canale else [36]
        consigliato = min(candidati, key=lambda c: (per_canale.get(c, 0), c))
    return {
        "reti": sorted(({"ssid": r.get("ssid") or "(nascosta)", "bssid": r.get("bssid"), "canale": r.get("channel"),
                         "segnale": r.get("signal")} for r in vicine), key=lambda x: -(x["segnale"] or -200)),
        "per_canale": dict(sorted(per_canale.items())),
        "consigliato": consigliato,
    }


def trova_cliente(aps: dict, mac: str) -> dict | None:
    """Il client Wi‑Fi col MAC dato nello stato degli AP: {ap, iface, signal, ...} col segnale migliore."""
    visti = [c for a in aps.values() for c in a.get("clienti", []) if c["mac"].lower() == mac]
    return max(visti, key=lambda c: c.get("signal") or -200) if visti else None
