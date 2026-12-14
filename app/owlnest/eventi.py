"""Eventi di rete (collegamenti Wi‑Fi e avvisi di OpenWISP) e storico del traffico (RRD di OPNsense).

Funzioni pure: i dati grezzi entrano, quelli per il pannello escono.
"""
from __future__ import annotations

import html
import math
import re
from datetime import datetime

# periodo -> (livello RRD di OPNsense, punti): livello 1 = un valore ogni 5 minuti, livello 2 = uno all'ora
PERIODI = {"24h": (1, 288), "7g": (2, 168), "30g": (2, 720)}


def _quando(iso: str) -> float:
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except (AttributeError, ValueError):
        return 0.0


def eventi(sessioni: list[dict], notifiche: list[dict], nomi: dict[str, str], nomi_ap: dict[str, str],
           limite: int = 100) -> list[dict]:
    """Dal più recente: ogni sessione Wi‑Fi dà "collegato" e, se è finita, "scollegato"."""
    out = []
    for s in sessioni:
        mac = ((s.get("client") or {}).get("mac_address") or "").lower()
        base = {"mac": mac, "dispositivo": nomi.get(mac) or mac, "ssid": s.get("ssid") or "",
                "ap": nomi_ap.get(s.get("device"), s.get("device") or "")}
        for campo, tipo in (("start_time", "collegato"), ("stop_time", "scollegato")):
            if s.get(campo):
                out.append({"ts": _quando(s[campo]), "tipo": tipo, **base})
    for n in notifiche:
        testo = html.unescape(re.sub(r"<[^>]+>", "", n.get("message") or "")).strip()
        out.append({"ts": _quando(n.get("timestamp")), "tipo": "avviso", "testo": testo})
    return sorted(out, key=lambda e: -e["ts"])[:limite]


def serie_traffico(dati: dict, punti: int) -> list[list]:
    """[[millisecondi, scaricati bit/s, inviati bit/s]] dalla risposta systemHealth del traffico WAN."""
    serie = {s.get("key"): dict((t, v) for t, v in s.get("values", [])) for s in (dati.get("set") or {}).get("data", [])}
    giu, su = serie.get("inpass", {}), serie.get("outpass", {})

    def bit(v):
        return None if v is None or (isinstance(v, float) and math.isnan(v)) else round(float(v) * 8)

    return [[t, bit(giu[t]), bit(su.get(t))] for t in sorted(giu)[-punti:]]


def volumi(dati: dict, confini: dict[str, tuple[float, float]]) -> dict[str, dict]:
    """Byte passati dalla WAN in ogni periodo (da, a) in secondi, dallo storico RRD (byte/s per intervallo).

    `ore_mancanti` conta gli intervalli senza misura; `dal` è la prima misura se il periodo comincia prima.
    """
    serie = {s.get("key"): dict((t, v) for t, v in s.get("values", [])) for s in (dati.get("set") or {}).get("data", [])}
    tempi = sorted(serie.get("inpass", {}))
    passo = (tempi[1] - tempi[0]) / 1000 if len(tempi) > 1 else 0

    def misura(chiave, t):
        v = serie.get(chiave, {}).get(t)
        return None if v is None or math.isnan(float(v)) else float(v)

    out = {}
    for nome, (da, a) in confini.items():
        giu, su, mancanti = 0.0, 0.0, 0
        for t in tempi:
            if not da <= t / 1000 < a:
                continue
            i, o = misura("inpass", t), misura("outpass", t)
            if i is None or o is None:
                mancanti += 1
                continue
            giu += (i + (misura("inpass6", t) or 0)) * passo
            su += (o + (misura("outpass6", t) or 0)) * passo
        out[nome] = {"giu": round(giu), "su": round(su), "ore_mancanti": round(mancanti * passo / 3600),
                     "dal": tempi[0] if tempi and tempi[0] / 1000 > da + passo else None}
    return out
