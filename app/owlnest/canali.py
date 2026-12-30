"""Canali degli access point che trasmettono la stessa rete: owlnest li sceglie da solo perché non si disturbino.

Quando una rete si accende su un secondo AP, e poi una volta per notte, ogni AP coinvolto ascolta le reti intorno e
owlnest assegna i canali tutti insieme. Un canale scelto a mano nel pannello non si tocca: gli altri AP gli si adattano.
Si cambia solo se il guadagno è netto, perché ogni cambio stacca i client per qualche secondo.
"""
from __future__ import annotations

import logging
import re
import time

from . import reti

log = logging.getLogger("owlnest.canali")

GUADAGNO_MINIMO = 0.5      # sotto questo miglioramento il canale resta quello che è
NOSTRO = 0.5               # in più per un nostro AP: ha gli stessi client, quindi traffico sicuro
NON_SENTITO = 0.2          # un nostro AP che nessuno dei due sente: probabilmente lontano, ma meglio evitarlo
# 5 GHz: costo in più dove la potenza ammessa in Europa è minore (52-64: 20 dBm, 36-48: 23, 100-140: 27)
POTENZA = ((52, 64, 0.3), (36, 48, 0.15), (100, 140, 0.0))   # da sola non basta a far cambiare canale
METEO = {120, 124, 128}    # radar meteo: 10 minuti di silenzio prima di trasmettere
ORE_NOTTE = range(3, 6)


def peso(segnale: int | None) -> float:
    """Quanto disturba una rete sentita con questo segnale: 0 a -95 dBm, 1 da -55 dBm in su."""
    return min(1.0, max(0.0, ((-95 if segnale is None else segnale) + 95) / 40))


def larghezza(htmode: str) -> int:
    m = re.search(r"(\d+)", htmode or "")
    return int(m[1]) if m else 20


def blocco(canale: int, mhz: int) -> set[int]:
    """I canali da 20 MHz occupati a 5 GHz da un canale largo mhz."""
    primo = 149 if canale >= 149 else 100 if canale >= 100 else 36
    n = max(1, mhz // 20)
    inizio = primo + (canale - primo) // (4 * n) * 4 * n
    return set(range(inizio, inizio + 4 * n, 4))


def candidati(banda: str, mhz: int, permessi: list[int]) -> list[int]:
    if banda == "2":
        return [c for c in (1, 6, 11) if c in permessi]
    out = []
    for c in (*range(36, 65, 4), *range(100, 141, 4)):
        b = blocco(c, mhz)
        if c == min(b) and b <= set(permessi) and not b & METEO and max(b) <= 140 and not (min(b) < 65 < max(b)):
            out.append(c)
    return out


def sovrapposizione(banda: str, a: int, mhz_a: int, b: int, mhz_b: int) -> float:
    if banda == "2":   # i canali distano 5 MHz e una rete ne occupa 20
        return max(0.0, 1 - abs(a - b) / 5)
    return 1.0 if blocco(a, mhz_a) & blocco(b, mhz_b) else 0.0


def vicini(scansione: list[dict], banda: str, propri: set[str]) -> list[dict]:
    """Le radio altrui sentite in una banda. Più reti dello stesso apparato sullo stesso canale contano una volta."""
    out: dict[tuple, dict] = {}
    for r in scansione:
        bssid, canale = (r.get("bssid") or "").lower(), r.get("channel")
        if not canale or bssid in propri or str(r.get("band") or banda) != banda:
            continue
        # le reti aggiuntive di un AP cambiano il primo o l'ultimo byte del BSSID
        chiave = (bssid[3:14], int(canale))
        mhz = (r.get("vht_operation") or {}).get("channel_width") or 20
        v = {"canale": int(canale), "segnale": r.get("signal"), "mhz": mhz if mhz in (40, 80, 160) else 20}
        if chiave not in out or (v["segnale"] or -200) > (out[chiave]["segnale"] or -200):
            out[chiave] = v
    return list(out.values())


def costo(banda: str, nome: str, canale: int, radio: dict[str, dict], scelti: dict[str, int], sentiti: dict[tuple[str, str], int]) -> float:
    r = radio[nome]
    tot = sum(peso(v["segnale"]) * sovrapposizione(banda, canale, r["mhz"], v["canale"], v["mhz"]) for v in r["vicini"])
    for altro, c in scelti.items():
        if altro != nome:
            s = [sentiti[k] for k in ((nome, altro), (altro, nome)) if k in sentiti]
            tot += (peso(max(s)) + NOSTRO if s else NON_SENTITO) * sovrapposizione(banda, canale, r["mhz"], c, radio[altro]["mhz"])
    if banda == "5":
        tot += next((p for a, b, p in POTENZA if a <= canale <= b), 0.0)
    return tot


def assegna(banda: str, radio: dict[str, dict], sentiti: dict[tuple[str, str], int]) -> dict[str, int]:
    """I soli canali da cambiare: {ap: canale}.

    radio: {ap: {"canale", "mhz", "candidati", "vicini"}}; senza candidati = canale fisso, gli altri gli si adattano.
    sentiti: {(chi ascolta, chi trasmette): segnale} tra i nostri AP.
    """
    scelti = {n: r["canale"] for n, r in radio.items()}
    for _ in range(2 * len(radio)):   # ogni giro muove l'AP che ci guadagna di più, poi si ricalcola
        mosse = []
        for n, r in sorted(radio.items()):
            if r["candidati"]:
                ora = costo(banda, n, scelti[n], radio, scelti, sentiti)
                meglio, c = min((costo(banda, n, c, radio, scelti, sentiti), c) for c in r["candidati"])
                if ora - meglio >= GUADAGNO_MINIMO:
                    mosse.append((meglio - ora, n, c))
        if not mosse:
            break
        _, n, c = min(mosse)
        scelti[n] = c
    return {n: c for n, c in scelti.items() if c != radio[n]["canale"]}


def condivise(ap: dict[str, dict]) -> dict[str, set[str]]:
    """{banda: AP} che trasmettono in quella banda una rete accesa anche su un altro AP."""
    reti_: dict[tuple[str, str], set[str]] = {}
    for n, a in ap.items():
        for r in a.get("radio", []) if a.get("online") else []:
            if r.get("ssid") and r.get("banda") and r.get("canale"):
                reti_.setdefault((r["banda"][:1], r["ssid"]), set()).add(n)
    out: dict[str, set[str]] = {}
    for (b, _), nomi in reti_.items():
        if len(nomi) > 1 and b in "25":
            out.setdefault(b, set()).update(nomi)
    return out


def firma(gruppi: dict[str, set[str]]) -> str:
    return ";".join(f"{b}:{','.join(sorted(n))}" for b, n in sorted(gruppi.items()))


def da_fare(gruppi: dict[str, set[str]], ultimo: tuple[str, float], adesso: float) -> bool:
    """Subito se una rete si è accesa su un altro AP; se no una volta per notte. Un AP spento non fa ripartire il giro."""
    if not gruppi:
        return False
    def coppie(f: str) -> set[tuple[str, str]]:
        return {(p.split(":")[0], n) for p in f.split(";") if p for n in p.split(":", 1)[1].split(",")}
    if coppie(firma(gruppi)) - coppie(ultimo[0]):
        return True
    return time.localtime(adesso).tm_hour in ORE_NOTTE and adesso - ultimo[1] > 20 * 3600


async def giro(aps: dict, stati: dict[str, dict], registrati: dict[str, dict], ow, reg, adesso: float | None = None) -> dict:
    """Un controllo: ascolta, sceglie e scrive in OpenWISP. {ap: {radio: canale}} dei canali cambiati.

    aps: client ubus per nome; registrati: {nome: dispositivo OpenWISP}."""
    adesso = adesso or time.time()
    gruppi = condivise(stati)
    if not da_fare(gruppi, reg.canali_giro(), adesso):
        return {}
    if any((registrati.get(n) or {}).get("config") == "modified" for ns in gruppi.values() for n in ns):
        return {}   # una modifica sta ancora arrivando a un AP: se ne riparla al prossimo giro
    propri = {r["bssid"]: n for n, a in stati.items() for r in a.get("radio", []) if r.get("bssid")}
    automatici = reg.canali_automatici()
    cambi: dict[str, dict[str, int]] = {}
    for b, nomi in gruppi.items():
        radio, sentiti, sezione = {}, {}, {}
        for n in sorted(nomi):
            r = next(x for x in stati[n]["radio"] if (x.get("banda") or "")[:1] == b and x.get("canale"))
            radio[n] = {"canale": int(r["canale"]), "mhz": 20, "candidati": [], "vicini": []}
            try:
                det = {k: x for k, x in (await aps[n].radio_dettagli()).items() if x["banda"][:1] == b}
                k, x = next(iter(det.items()))
                radio[n]["mhz"] = larghezza(x["attuale"]["htmode"])
                visti = await aps[n].scansione(r["iface"])
                radio[n]["vicini"] = vicini(visti, b, set(propri))
                for v in visti:
                    altro = propri.get((v.get("bssid") or "").lower())
                    if altro and altro != n and v.get("signal") is not None:
                        sentiti[n, altro] = max(v["signal"], sentiti.get((n, altro), -200))
                d = registrati.get(n) or {}
                if len(det) != 1 or d.get("config") != "applied":
                    continue
                scelta = str((await reti.radio_scelte(ow, d["id"])).get(k, {}).get("channel") or "")
                if scelta and scelta != str(automatici.get((n, k), "")):
                    continue   # scelto a mano
                # certe radio danno per vietato proprio il canale che stanno usando
                permessi = [int(c) for c in x["canali"]] + [radio[n]["canale"]]
                radio[n]["candidati"], sezione[n] = candidati(b, radio[n]["mhz"], permessi), k
            except Exception as e:   # noqa: BLE001 - un AP che non ascolta resta dov'è e gli altri gli si adattano
                log.warning("canali: %s non letto: %s %s", n, type(e).__name__, e)
        for n, c in assegna(b, radio, sentiti).items():
            cambi.setdefault(n, {})[sezione[n]] = c
    for n, nuovi in cambi.items():
        for k, c in nuovi.items():   # prima il ricordo: se la risposta si perde, il canale resta riconosciuto come nostro
            reg.salva_canale_automatico(n, k, c)
        await reti.imposta_canali(ow, registrati[n]["id"], nuovi)
        reg.annota(utente="owlnest", ip="", azione="canale scelto da solo", oggetto=n,
                   dettagli={k: {"channel": str(c)} for k, c in nuovi.items()}, esito="ok")
    reg.salva_canali_giro(firma(gruppi), adesso)
    return cambi
