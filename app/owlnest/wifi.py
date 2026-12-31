"""Fase 3: Wi‑Fi centralizzato (gruppo OpenWISP) e azioni istantanee sugli AP (ubus).

Regola: le impostazioni persistenti (SSID, password) vivono nel gruppo OpenWISP "owlnest Wi-Fi",
il cui template genera le reti owlnest2g/owlnest5g su ogni AP del gruppo. ubus serve solo per
azioni che non lasciano traccia nella configurazione (disconnetti, sposta, scansione, riavvio).
"""
from __future__ import annotations

import copy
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


# sicurezza mostrata nel pannello -> (protocol netjsonconfig, ieee80211w). Con netjsonconfig 1.3
# "wpa2_personal_mixed" diventa sae-mixed, cioè WPA2 e WPA3 insieme.
SICUREZZA = {"wpa2": ("wpa2_personal", None), "wpa2/3": ("wpa2_personal_mixed", "1"), "wpa3": ("wpa3_personal", "2")}
# banda scelta -> radio su cui la rete resta spenta (radio0 = 2,4 GHz, radio1 = 5 GHz)
BANDE = {"": (), "2g": ("radio1",), "5g": ("radio0",)}


def _senza_fili(cfg: dict) -> list[dict]:
    return [i for i in cfg.get("interfaces", []) if i.get("type") == "wireless"]


def leggi_opzioni(cfg: dict) -> dict:
    """Nascosta, sicurezza e banda di una rete, dalla configurazione netjsonconfig del suo template."""
    ifs = _senza_fili(cfg)
    w = ifs[0]["wireless"] if ifs else {}
    proto = (w.get("encryption") or {}).get("protocol")
    spente = {i["wireless"].get("radio") for i in ifs if i.get("disabled")}
    return {"nascosta": bool(w.get("hidden")),
            "sicurezza": next((k for k, v in SICUREZZA.items() if v[0] == proto), "wpa2"),
            "banda": next((k for k, v in BANDE.items() if set(v) == spente), "")}


def valida_opzioni(dati: dict, prima: dict) -> dict:
    """Le opzioni chieste; quelle non mandate restano come prima."""
    o = {k: dati.get(k, prima[k]) for k in ("nascosta", "sicurezza", "banda")}
    if o["sicurezza"] not in SICUREZZA or o["banda"] not in BANDE:
        raise ErroreAzione("Sicurezza o banda non valida")
    o["nascosta"] = bool(o["nascosta"])
    return o


def applica_opzioni(cfg: dict, o: dict) -> dict:
    """Copia di cfg con le opzioni scritte nelle interfacce wireless. I valori di partenza
    (WPA2, visibile, tutte le bande) non aggiungono nessuna chiave."""
    cfg = copy.deepcopy(cfg)
    proto, mfp = SICUREZZA[o["sicurezza"]]
    for i in _senza_fili(cfg):
        w = i["wireless"]
        w["encryption"]["protocol"] = proto
        for dove, chiave, valore in ((w["encryption"], "ieee80211w", mfp), (w, "hidden", o["nascosta"] or None),
                                     (i, "disabled", w.get("radio") in BANDE[o["banda"]] or None)):
            if valore is None:
                dove.pop(chiave, None)
            else:
                dove[chiave] = valore
        if "mobility_domain" in w:
            roaming_veloce(w, o.get("roaming", bool(w.get("ieee80211r"))))
    return cfg


def roaming_veloce(w: dict, acceso: bool) -> None:
    """802.11r su una rete netjsonconfig. Con WPA2 ogni AP ricava le chiavi dalla password; con WPA3 non può, e
    OpenWrt le fa passare da un AP all'altro cifrate con dominio e password, che devono quindi essere uguali."""
    w["ieee80211r"] = acceso
    w["ft_psk_generate_local"] = w["encryption"]["protocol"] == "wpa2_personal"


CAMPI_RADIO = ("channel", "htmode", "txpower")


def larghezze(htmode: str, banda: str, supportati: list[str]) -> list[str]:
    """Larghezze che la radio sa fare (dall'htmodes di iwinfo), dello stesso standard di quella attuale."""
    m = re.match(r"^(EHT|HE|VHT|HT)\d+", htmode or "")
    if not m:
        return []
    massimo = 40 if banda == "2g" else 320
    return [x for x in supportati if re.fullmatch(rf"{m[1]}(\d+)", x) and int(x[len(m[1]):]) <= massimo]


def valida_radio(richiesta: dict, radio: dict) -> list[dict]:
    """Dalle scelte del pannello alle sezioni UCI "wifi-device" da scrivere. Un campo vuoto non è
    gestito: l'AP tiene il suo valore. radio: {nome: {"banda", "canali", "larghezze"}}."""
    voci = []
    for nome, scelte in (richiesta or {}).items():
        r = radio.get(nome)
        if not r:
            raise ErroreAzione("Radio sconosciuta")
        ammessi = {"channel": ["auto", *map(str, r["canali"])], "htmode": r["larghezze"],
                   "txpower": [str(n) for n in range(1, 31)]}
        v = {k: str(scelte.get(k) or "") for k in CAMPI_RADIO}
        if any(x and x not in ammessi[k] for k, x in v.items()):
            raise ErroreAzione("Canale, larghezza o potenza non validi per questa radio")
        v = {k: x for k, x in v.items() if x}
        if v:
            voci.append({"config_name": "wifi-device", "config_value": nome, **v})
    return voci


def qr_wifi(ssid: str, chiave: str, nascosta: bool = False) -> str:
    """Testo del QR standard per unirsi a una rete Wi‑Fi (Android e iOS lo leggono dalla fotocamera)."""
    e = lambda s: re.sub(r'([\\;,:"])', r"\\\1", s)  # noqa: E731
    accesso = f"T:WPA;S:{e(ssid)};P:{e(chiave)};" if chiave else f"T:nopass;S:{e(ssid)};"  # senza password: rete aperta
    return f"WIFI:{accesso}{'H:true;' if nascosta else ''};"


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
