"""Verifica di funzionamento e sicurezza. Funzione pura: ogni fonte può essere il dato o l'errore nel leggerlo."""
from __future__ import annotations

import re


def diagnosi(wan: dict, lan: dict, errori: dict, ap: list[dict], openwrt_stabile: str | None,
             inoltri, vpn, firmware, certificati, wifi) -> list[dict]:
    righe: list[dict] = []

    def riga(gruppo, esito, titolo, testo, vai=""):
        righe.append({"gruppo": gruppo, "esito": esito, "titolo": titolo, "testo": testo, "vai": vai})

    def letta(gruppo, titolo, x, vai):
        if isinstance(x, BaseException):
            riga(gruppo, "attenzione", titolo, "non verificabile", vai)
            return False
        return True

    F, S = "Funzionamento", "Sicurezza"
    for nome, x in (("WAN", wan), ("LAN", lan)):
        if errori.get("opnsense") or not x.get("stato"):
            riga(F, "attenzione", nome, "non verificabile", "sorgenti")
        else:
            su = x["stato"] == "up"
            riga(F, "ok" if su else "errore", nome, "attiva" if su else "non attiva", "sorgenti")
    riga(F, "attenzione" if errori else "ok", "Sorgenti dati",
         f"con errori: {', '.join(sorted(errori))}" if errori else "rispondono tutte", "sorgenti")
    for a in ap:
        if not a["online"]:
            riga(F, "errore", a["nome"], "access point non raggiungibile", "ap")
        elif a["config"] not in (None, "applied"):
            riga(F, "attenzione", a["nome"], f"configurazione OpenWISP: {a['config']}", "ap")
        else:
            riga(F, "ok", a["nome"], "access point online", "ap")

    if letta(S, "Aggiornamenti OPNsense", firmware, "sistema"):
        n = firmware.get("aggiornamenti") or 0
        riga(S, "attenzione" if n else "ok", "Aggiornamenti OPNsense",
             f"da installare: {n}" if n else "nessuno in attesa", "sistema")

    def numeri(v):
        return tuple(int(x) for x in re.findall(r"\d+", v)[:3])

    vecchi = []
    for a in ap:
        m = re.search(r"OpenWrt (\d+\.\d+\.\d+)", a.get("versione") or "")
        if m and openwrt_stabile and numeri(m[1]) < numeri(openwrt_stabile):
            vecchi.append(a["nome"])
    if not openwrt_stabile:
        riga(S, "attenzione", "Firmware access point", "non verificabile", "sistema")
    else:
        riga(S, "attenzione" if vecchi else "ok", "Firmware access point",
             f"da aggiornare: {', '.join(vecchi)}" if vecchi else "aggiornati", "sistema")
    if letta(S, "Certificati", certificati, "certificati"):
        brutti = [c["nome"] for c in certificati if c.get("stato") in ("presto", "scaduto")]
        ignoti = [c["nome"] for c in certificati if c.get("stato") not in ("ok", "presto", "scaduto")]
        if brutti:
            riga(S, "attenzione", "Certificati", f"da rinnovare: {', '.join(brutti)}", "certificati")
        elif ignoti:
            riga(S, "attenzione", "Certificati", f"non leggibili: {', '.join(ignoti)}", "certificati")
        else:
            riga(S, "ok", "Certificati", "tutti validi", "certificati")
    if letta(S, "Porte aperte verso Internet", inoltri, "porte"):
        attive = [f"{i.get('porta_esterna') or '?'} → {i.get('ip') or '?'}" for i in inoltri if i.get("attivo")]
        riga(S, "info" if attive else "ok", "Porte aperte verso Internet", ", ".join(attive) if attive else "nessuna", "porte")
    if letta(S, "VPN", vpn, "vpn"):
        if not vpn["server"].get("attivo"):
            riga(S, "ok", "VPN", "spenta", "vpn")
        else:
            n = sum(1 for d in vpn["dispositivi"] if d.get("attivo"))
            riga(S, "info", "VPN", f"dispositivi autorizzati: {n}", "vpn")
    if letta(S, "Wi‑Fi di casa", wifi, "ap"):
        debole = wifi["sicurezza"] not in ("wpa2", "wpa2/3", "wpa3")
        riga(S, "attenzione" if debole else "ok", "Wi‑Fi di casa", f"protezione {wifi['sicurezza'].upper()}", "ap")
        riga(S, "info" if wifi["ospiti"] else "ok", "Wi‑Fi ospiti", "accesa" if wifi["ospiti"] else "spenta", "ap")
    return righe
