"""Fase 5: aggiornamento firmware degli AP con owut (lanciato da /etc/owlnest/firmware.sh sull'AP).

owut chiede a sysupgrade.openwrt.org un'immagine con gli stessi pacchetti installati (agente OpenWISP,
wpad, ...), la scarica, la verifica e la installa: la configurazione resta, l'AP si riavvia.
"""
from __future__ import annotations

import re

AZIONI = ("controlla", "aggiorna")
_PACCHETTO = re.compile(r"^\s+\S+\s+\d")  # righe della tabella dei pacchetti: non servono al riepilogo


def riassumi(testo: str) -> dict:
    """Riassume l'uscita di `firmware.sh stato`: fase, esito, versioni, pacchetti, ultima riga utile."""
    r: dict = {"in_corso": False, "fase": None, "inizio": None, "fine": None, "codice": None,
               "da": None, "a": None, "pacchetti_vecchi": 0, "sicuro": None, "errori": [], "ultima": None}
    for riga in (testo or "").splitlines():
        s = riga.strip()
        if not s:
            continue
        if s.startswith("in_corso="):
            r["in_corso"] = s.endswith("=1")
        elif s.startswith("fase="):
            m = re.match(r"fase=(\w+) inizio=(\d+)", s)
            if m:
                r["fase"], r["inizio"] = m[1], int(m[2])
        elif s.startswith("fine="):
            m = re.match(r"fine=(\d+) (\d+)", s)
            if m:
                r["codice"], r["fine"] = int(m[1]), int(m[2])
        elif s.startswith("Version-from"):
            r["da"] = _versione(s)
        elif s.startswith("Version-to"):
            r["a"] = _versione(s)
        else:
            m = re.match(r"(\d+) packages? (?:are|is) out-of-date", s)
            if m:
                r["pacchetti_vecchi"] = int(m[1])
            elif "safe to proceed" in s:
                r["sicuro"] = True
            elif s.upper().startswith("ERROR") or "not safe" in s.lower():
                r["errori"].append(s[:200])
                r["sicuro"] = False
            if not _PACCHETTO.match(riga):
                r["ultima"] = s[:200]
    return r


def _versione(riga: str) -> str:
    # "Version-from   25.12.6 r33311-981c978eff (kernel 6.12.112)" -> "25.12.6 r33311-981c978eff"
    v = riga.split(None, 1)[1] if len(riga.split(None, 1)) > 1 else ""
    return v.split(" (")[0].strip()


def da_aggiornare(r: dict) -> bool:
    """Vale la pena aggiornare: release nuova o pacchetti vecchi, e owut lo considera sicuro."""
    if r.get("fase") != "controlla" or r.get("codice") != 0 or not r.get("sicuro"):
        return False
    return (r.get("da") != r.get("a")) or r.get("pacchetti_vecchi", 0) > 0
