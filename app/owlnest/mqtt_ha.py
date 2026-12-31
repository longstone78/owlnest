"""Presenza dei dispositivi verso Home Assistant, via MQTT discovery (attivo solo con MQTT_HOST).

Ogni dispositivo noto diventa un device_tracker: home se è online (o lo era da meno di `ritardo` secondi),
altrimenti not_home. Il MAC lega l'entità al dispositivo che HA già conosce.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
import unicodedata

import aiomqtt

PREFISSO = "homeassistant"
BASE = "owlnest"
T_STATO = f"{BASE}/stato"


def id_proposto(nome: str, mac: str) -> str:
    """Id che HA dà all'entità quando la crea: nome del dispositivo più la fine del MAC, così due "iPhone" si distinguono.

    Senza id proposto HA usa solo il nome e aggiunge un numero progressivo (iphone_11), che sembra un modello.
    HA lo guarda solo alla creazione: le entità che ci sono già, e quelle rinominate a mano, non cambiano.
    """
    m = mac.replace(":", "").lower()
    ascii_ = unicodedata.normalize("NFKD", nome).encode("ascii", "ignore").decode().lower()
    n = re.sub(r"[^a-z0-9]+", "_", ascii_).strip("_")
    if not n or n.replace("_", "") == m:  # nome ancora sconosciuto: owlnest mostra il MAC
        return f"device_tracker.owlnest_{m}"
    return f"device_tracker.owlnest_{n}_{m[-6:]}"


class Ponte:
    """Decide che cosa pubblicare. Senza rete: l'elenco dispositivi entra, i messaggi escono."""

    def __init__(self, ritardo: float = 180, avvio: float | None = None, casa: tuple[float, float] | None = None):
        self.ritardo = ritardo
        self.casa = casa  # (lat, lon) della zona casa di HA: senza, il tracker non entra in zone.home
        self.avvio = time.time() if avvio is None else avvio
        self.visto: dict[str, float] = {}
        self.inviati: dict[str, str] = {}
        self.su_wifi: set[str] = set()

    def messaggi(self, disp: list[dict], ora: float) -> list[tuple[str, str]]:
        coda = []
        for d in disp:
            mac = d["mac"]
            i = mac.replace(":", "")
            if d.get("wifi"):
                self.su_wifi.add(mac)
            # Un telefono visto sul Wi-Fi conta solo finche' l'AP lo ha: la riga ARP di OPNsense resta ~20 minuti.
            online = d["online"] and (bool(d.get("wifi")) or mac not in self.su_wifi)
            if online:
                self.visto[mac] = ora
            home = online or (mac in self.visto and ora - self.visto[mac] < self.ritardo)
            t = f"{BASE}/tracker/{i}"
            coda.append((f"{PREFISSO}/device_tracker/owlnest_{i}/config", json.dumps({
                "name": None, "unique_id": f"owlnest_{i}", "default_entity_id": id_proposto(d["nome"], mac),
                "source_type": "router",
                "state_topic": f"{t}/stato", "json_attributes_topic": f"{t}/attr",
                "payload_home": "home", "payload_not_home": "not_home",
                "availability_topic": T_STATO,
                "device": {"name": d["nome"], "connections": [["mac", mac]]},
            }, sort_keys=True)))
            # Appena avviato, chi risulta offline tiene lo stato già salvato in MQTT: i dati possono mancare ancora.
            if home or ora - self.avvio >= self.ritardo:
                coda.append((f"{t}/stato", "home" if home else "not_home"))
            w = d.get("wifi") or {}
            attr = {
                "ip": d.get("ip") or "", "connessione": d.get("connessione") or "", "ap": w.get("ap") or "",
                "ssid": w.get("ssid") or "", "produttore": d.get("produttore") or "", "mac": mac,
            }
            if self.casa:  # HA calcola in_zones solo dalle coordinate: a casa, quelle della zona casa
                # Fuori casa vanno a null: senza, HA tiene le ultime e la persona resta in zone.home (HA logga un avviso).
                attr.update(latitude=self.casa[0] if home else None, longitude=self.casa[1] if home else None, gps_accuracy=0)
            coda.append((f"{t}/attr", json.dumps(attr, sort_keys=True)))
        nuovi = [(t, p) for t, p in coda if self.inviati.get(t) != p]
        self.inviati.update(nuovi)
        return nuovi


async def esegui(get_disp, e: dict, errore) -> None:
    """Connessione fissa al broker, con ripresa dopo ogni caduta. `errore(exc|None)` segnala lo stato."""
    casa = (float(e["MQTT_CASA_LAT"]), float(e["MQTT_CASA_LON"])) if e.get("MQTT_CASA_LAT") and e.get("MQTT_CASA_LON") else None
    ponte = Ponte(float(e.get("MQTT_RITARDO", 180)), casa=casa)
    while True:
        try:
            async with aiomqtt.Client(e["MQTT_HOST"], int(e.get("MQTT_PORT", 1883)), username=e.get("MQTT_USER") or None,
                                      password=e.get("MQTT_PASSWORD") or None,
                                      will=aiomqtt.Will(T_STATO, "offline", retain=True)) as c:
                await c.publish(T_STATO, "online", retain=True)
                ponte.inviati.clear()
                while True:
                    for t, p in ponte.messaggi(get_disp(), time.time()):
                        await c.publish(t, p, retain=True)
                    errore(None)
                    await asyncio.sleep(10)
        except Exception as x:  # broker giù o rifiuta: si riprova, il pannello continua
            errore(x)
            await asyncio.sleep(30)
