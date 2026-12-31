"""owlnest: pannello unico di rete. Fase 2: modifiche su OPNsense con 2FA e registro; 2b: porte, VPN, aggiornamenti, backup."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import ipaddress
import os
import re
import secrets
import socket
import time
from contextlib import asynccontextmanager
from datetime import datetime
from urllib.parse import parse_qs
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import accessi_env, cablaggio, totp
from .azioni import ErroreAzione, Scrittura, nome_host, valida_ip_lan, valida_mac, valida_nome_libero
from .merge import qualita_segnale, unisci_dispositivi
from .registro import Registro
from .servizi import (PROTOCOLLI, VPN, Inoltri, Sistema, qr_svg, valida_descrizione, valida_nome_vpn,
                      valida_porta)
from . import certificati as cert
from . import canali, config
from .mappa import costruisci as costruisci_mappa, ssid_vlan_da_uci
from . import firmware as fw
from . import permesso_vlan
from . import password_ap
from . import promemoria
from . import reti
from .eventi import PERIODI, eventi, serie_traffico, volumi
from .dhcp import DHCP
from .ipv6 import IPv6
from . import mqtt_ha
from . import nomi as nomi_unici
from .diagnosi import diagnosi
from .vlan import VLAN
from .controllo import (NOME_ADGUARD, client_adguard, descrivi_orari, in_pausa, script_installa_ap, uguali_adguard,
                        valida_orari, valida_servizi)
from .sources import AdGuard, OPNsense, OpenWISP, UbusAP
from .wifi import (CAMPI_RADIO, GRUPPO_WIFI, applica_opzioni, larghezze, leggi_opzioni, qr_wifi, valida_radio, riassumi_scansione, trova_cliente, valida_chiave,
                   valida_opzioni, valida_ssid)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("owlnest")

BASE = Path(__file__).parent
CONF = config.conf_ap()
SESSIONE_ORE = 12
# variables in the context of the OpenWISP Wi-Fi group (see openwisp/setup_openwisp.py)
_V = config.ident_var()
K_ssid, K_wifi_key, K_ospiti_ssid, K_ospiti_key = (f"{_V}_ssid", f"{_V}_wifi_key", f"{_V}_ospiti_ssid", f"{_V}_ospiti_key")

stato: dict = {"opnsense": None, "dispositivi_opn": None, "discovery": [], "ap": {}, "openwisp": [],
               "errori": {}, "aggiornato": {}, "traffico": {}, "nomi_dns": {}, "certificati": []}
sessioni: dict[str, tuple[str, float]] = {}  # token -> (utente, scadenza)
tentativi: dict[str, list[float]] = {}
codici_usati: dict[str, float] = {}  # un codice TOTP vale una volta sola
ctx: dict = {}


def verifica_password(pw: str) -> bool:
    # OWLNEST_ADMIN_HASH = scrypt:<sale hex>:<hash hex>
    try:
        _, sale, h = os.environ["OWLNEST_ADMIN_HASH"].split(":")
    except (KeyError, ValueError):
        return False
    calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(sale), n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(calc.hex(), h)


def _errore(nome: str, e: Exception | None) -> None:
    if e is None:
        stato["errori"].pop(nome, None)
    else:
        stato["errori"][nome] = f"{type(e).__name__}: {e}"[:300]
        log.warning("%s: %s", nome, e)


async def ciclo(nome: str, intervallo: float, fn, ritardo: float = 0) -> None:
    await asyncio.sleep(ritardo)
    while True:
        try:
            await fn()
            _errore(nome, None)
            stato["aggiornato"][nome] = time.time()
        except Exception as e:  # una sorgente giù non deve fermare le altre
            _errore(nome, e)
        await asyncio.sleep(intervallo)


def _calcola_traffico(contatori: dict) -> None:
    adesso = time.time()
    for nome, v in contatori.items():
        try:
            rx, tx = int(v["bytes received"]), int(v["bytes transmitted"])
        except (KeyError, ValueError):
            continue
        prec = stato["traffico"].get(nome)
        if prec and adesso > prec["t"] and rx >= prec["rx"] and tx >= prec["tx"]:
            dt = adesso - prec["t"]
            giu, su = (rx - prec["rx"]) * 8 / dt, (tx - prec["tx"]) * 8 / dt
        else:
            giu = su = None
        stato["traffico"][nome] = {"t": adesso, "rx": rx, "tx": tx, "giu_bps": giu, "su_bps": su}


def avvia_ap(nome: str, url: str) -> None:
    """Crea il client ubus di un AP e il suo ciclo di lettura ogni 5 s (anche per AP aggiunti a caldo)."""
    e = os.environ
    comune, propria = e["UBUS_HUB_PASSWORD"], password_ap.leggi().get(nome)
    ap = UbusAP(nome, url, e["UBUS_HUB_USER"], propria or comune, config.ca_casa())
    ap.riserva = comune if propria else ""
    ctx["aps"][nome] = ap

    async def f():
        try:
            stato["ap"][ap.nome] = await ap.stato()
        except Exception:
            stato["ap"][ap.nome] = {"nome": ap.nome, "online": False, "radio": [], "clienti": []}
            ap.sid = None
            raise
    ctx["compiti"].append(asyncio.create_task(ciclo(f"ap:{nome}", 5, f)))


async def password_diverse() -> None:
    """Da' una password propria a ogni AP che risponde e ha ancora quella comune. Chi non risponde o non e' in OpenWISP resta com'e'."""
    registrati, proprie = dict(_ap_openwisp()), password_ap.leggi()
    for nome, ap in list(ctx["aps"].items()):
        if ap.password == proprie.get(nome) or not (stato["ap"].get(nome) or {}).get("online"):
            continue
        try:
            if await password_ap.passo(ap, ctx.get("ow"), (registrati.get(nome) or {}).get("id")):
                ctx["reg"].annota(utente="owlnest", ip="", azione="password propria per l'access point", oggetto=nome, dettagli={}, esito="ok")
        except Exception as e:   # noqa: BLE001 - un AP che non riesce non ferma gli altri: vale ancora la password di prima
            log.warning("password di %s non cambiata: %s", nome, type(e).__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    e = os.environ
    opn = OPNsense(e["OPNSENSE_URL"], e["OPNSENSE_KEY"], e["OPNSENSE_SECRET"], config.opnsense_ca())
    ow = OpenWISP(e["OPENWISP_URL"], e["OPENWISP_TOKEN"], config.ca_casa()) if e.get("OPENWISP_TOKEN") else None
    ctx["scr"] = Scrittura(opn, config.dns_prova())
    ctx["reg"] = Registro(config.db())
    ctx["inoltri"] = Inoltri(ctx["scr"])
    ctx["vpn"] = VPN(ctx["scr"], e.get("OWLNEST_WG_ENDPOINT", ""))
    ctx["sistema"] = Sistema(ctx["scr"])
    ctx["trust"] = cert.Trust(ctx["scr"])
    ctx["vlan"] = VLAN(ctx["scr"])
    ctx["dhcp"] = DHCP(ctx["scr"])
    ctx["ipv6"] = IPv6(ctx["scr"])
    ctx["ow"] = ow
    ctx["adguard"] = AdGuard(e["ADGUARD_URL"], e["ADGUARD_USER"], e["ADGUARD_PASSWORD"]) if e.get("ADGUARD_PASSWORD") else None
    ctx["aps"] = {}
    ctx["compiti"] = compiti = []
    for a in json.loads(CONF.read_text())["ap"] + ctx["reg"].ap_aggiunti():
        avvia_ap(a["nome"], a["url"])

    async def f_opn_stato():
        s = await opn.stato()
        _calcola_traffico(s["traffico"])
        stato["opnsense"] = s
        _scrivi_se_cambia("vlan.json", _vlan_mappate())

    async def f_opn_disp():
        stato["dispositivi_opn"] = await opn.dispositivi()

    async def f_discovery():
        stato["discovery"] = await opn.discovery()

    async def f_nomi():
        # Nomi dal DNS di OPNsense (dnsmasq) per chi non ne ha uno da lease o host statici.
        disp = unisci_dispositivi(**(stato["dispositivi_opn"] or {"leases": [], "static_hosts": [], "arp": []}),
                                  discovery=stato["discovery"], wifi_clients=[])
        ips = sorted({x["ip"] for x in disp if x["ip"] and nomi_unici.senza_nome(x)})
        nomi = {}
        for i in range(0, len(ips), 20):
            nomi.update(await opn.nomi_inversi(ips[i:i + 20]))
        stato["nomi_dns"] = nomi
        _scrivi_se_cambia("da_cercare.json", sorted(({"mac": x["mac"], "ip": x["ip"]} for x in dispositivi_correnti()
                                                     if x["online"] and x["ip"] and nomi_unici.senza_nome(x)), key=lambda x: x["mac"]))

    async def f_blocchi():
        await allinea_blocchi()

    async def f_ow():
        stato["openwisp"] = await ow.dispositivi()
        if not ctx.get("gruppo_wifi_id"):
            ctx["gruppo_wifi_id"] = (await ow.gruppo(GRUPPO_WIFI))["id"]

    async def f_canali():
        if await canali.giro(ctx["aps"], stato["ap"], dict(_ap_openwisp()), ow, ctx["reg"]):
            stato["openwisp"] = await ow.dispositivi()

    async def f_adguard():
        await allinea_adguard()

    async def f_openwrt():
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.get("https://downloads.openwrt.org/.versions.json")
            r.raise_for_status()
            stato["openwrt_stabile"] = r.json().get("stable_version")

    async def f_certificati():
        stato["certificati"] = [{"nome": c["nome"], "giorni": c["giorni"], "stato": c["stato"]}
                                for c in await tutti_i_certificati() if c["stato"] in ("presto", "scaduto")]

    compiti += [
        asyncio.create_task(ciclo("certificati", 6 * 3600, f_certificati, ritardo=40)),
        asyncio.create_task(ciclo("opnsense", 10, f_opn_stato)),
        asyncio.create_task(ciclo("opnsense-dispositivi", 15, f_opn_disp)),
        asyncio.create_task(ciclo("opnsense-discovery", 120, f_discovery)),
        asyncio.create_task(ciclo("opnsense-nomi", 120, f_nomi, ritardo=20)),
        asyncio.create_task(ciclo("cablaggio", 60, controlla_cavi, ritardo=90)),
        asyncio.create_task(ciclo("blocchi", 30, f_blocchi, ritardo=25)),
        asyncio.create_task(ciclo("openwrt-versioni", 6 * 3600, f_openwrt, ritardo=30)),
    ]
    if ctx["adguard"]:
        compiti.append(asyncio.create_task(ciclo("adguard", 60, f_adguard, ritardo=35)))
    if ow:
        compiti.append(asyncio.create_task(ciclo("canali", 120, f_canali, ritardo=90)))
        compiti.append(asyncio.create_task(ciclo("openwisp", 30, f_ow)))
        compiti.append(asyncio.create_task(ciclo("password-ap", 60, password_diverse, ritardo=60)))
    if e.get("MQTT_HOST"):
        compiti.append(asyncio.create_task(mqtt_ha.esegui(dispositivi_correnti, e, lambda x: _errore("mqtt", x))))
    yield
    for t in compiti:
        t.cancel()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(ErroreAzione)
async def _errore_azione(request: Request, e: ErroreAzione):
    return JSONResponse({"detail": str(e)}, status_code=400)


def _stesso_ap(d: dict, nome: str, a: dict) -> bool:
    """Dispositivo OpenWISP d = AP owlnest? Senza hostname l'agente usa il MAC (74:42:…), l'hostname diventa 74-42-…"""
    return d["nome"].replace(":", "-") in (a.get("hostname"), nome)


def utente(request: Request) -> str:
    t = request.cookies.get("owlnest") or ""
    u, scad = sessioni.get(t, ("", 0.0))
    if scad < time.time():
        sessioni.pop(t, None)
        raise HTTPException(401, "accesso richiesto")
    return u


def ip_client(request: Request) -> str:
    return request.headers.get("x-forwarded-for", request.client.host if request.client else "?").split(",")[0].strip()


def scrittura(request: Request) -> str:
    """Per le richieste che modificano: sessione valida + intestazione anti-CSRF."""
    u = utente(request)
    if request.headers.get("x-owlnest") != "1":
        raise HTTPException(403, "richiesta non valida")
    return u


FIDATO_GIORNI = 30


def impronta_fidato(token: str) -> str:
    # legata a password e segreto 2FA: cambiando uno dei due decadono tutti i browser ricordati
    return hashlib.sha256("|".join((token, os.environ.get("OWLNEST_ADMIN_HASH", ""),
                                    os.environ.get("OWLNEST_TOTP_SECRET", ""))).encode()).hexdigest()


def browser_fidato(request: Request) -> str | None:
    token = request.cookies.get("owlnest_fidato")
    return ctx["reg"].fidato(impronta_fidato(token)) if token else None


@app.get("/api/fidato")
async def api_fidato(request: Request):
    return {"fidato": browser_fidato(request) is not None}


@app.post("/api/fidati/dimentica")
async def api_fidati_dimentica(request: Request, response: Response):
    u = scrittura(request)
    ctx["reg"].dimentica_fidati()
    response.delete_cookie("owlnest_fidato")
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="browser ricordati dimenticati", oggetto="", dettagli={}, esito="ok")
    return {"ok": True}


@app.post("/api/login")
async def login(request: Request, response: Response):
    ip = ip_client(request)
    adesso = time.time()
    recenti = [x for x in tentativi.get(ip, []) if adesso - x < 300]
    if len(recenti) >= 5:
        raise HTTPException(429, "Troppi tentativi: riprova tra qualche minuto")
    dati = await request.json()
    segreto = os.environ.get("OWLNEST_TOTP_SECRET", "")
    cod = str(dati.get("codice", "")).strip()
    fidato = dati.get("utente") is not None and browser_fidato(request) == dati.get("utente")
    ok = (dati.get("utente") == os.environ.get("OWLNEST_ADMIN_USER", "admin")
          and verifica_password(dati.get("password", ""))
          and (fidato or (bool(segreto) and totp.verifica(segreto, cod) and cod not in codici_usati)))
    if not ok:
        tentativi[ip] = recenti + [adesso]
        await asyncio.sleep(1)
        raise HTTPException(401, "Utente, password o codice errati")
    tentativi.pop(ip, None)
    for c, ts in list(codici_usati.items()):
        if adesso - ts > 120:
            codici_usati.pop(c)
    if not fidato:
        codici_usati[cod] = adesso
        if dati.get("ricorda"):  # solo dopo un codice vero: la scadenza non si rinnova da sola
            fid = secrets.token_urlsafe(32)
            ctx["reg"].fida(impronta_fidato(fid), dati["utente"], adesso + FIDATO_GIORNI * 86400)
            response.set_cookie("owlnest_fidato", fid, httponly=True, secure=True, samesite="strict",
                                max_age=FIDATO_GIORNI * 86400)
    t = secrets.token_urlsafe(32)
    sessioni[t] = (dati["utente"], adesso + SESSIONE_ORE * 3600)
    response.set_cookie("owlnest", t, httponly=True, secure=True, samesite="strict", max_age=SESSIONE_ORE * 3600)
    return {"ok": True}


@app.post("/api/logout")
async def logout(request: Request, response: Response):
    sessioni.pop(request.cookies.get("owlnest", ""), None)
    response.delete_cookie("owlnest")
    return {"ok": True}


def _wan(s: dict | None) -> dict:
    if not s:
        return {}
    w = next((x for x in s["interfacce"] if x.get("identifier") == "wan"), {})
    t = stato["traffico"].get("wan", {})
    return {"stato": w.get("status"), "ip": w.get("addr4"), "gateway": (w.get("gateways") or [None])[0],
            "tipo": w.get("link_type"), "giu_bps": t.get("giu_bps"), "su_bps": t.get("su_bps")}


def _lan(s: dict | None) -> dict:
    w = next((x for x in (s or {}).get("interfacce", []) if x.get("identifier") == "lan"), {})
    return {"stato": w.get("status"), "ip": w.get("addr4")}


@app.get("/api/salute")
async def api_salute():
    """Health check without login (Docker HEALTHCHECK): only says the process answers."""
    return {"ok": True}


@app.get("/api/stato")
async def api_stato(request: Request):
    utente(request)
    opn = stato["opnsense"]
    aps = list(stato["ap"].values())
    disp = dispositivi_correnti()
    bloccati = ctx["reg"].bloccati()
    profili = ctx["reg"].profili()
    pausa = ctx.get("pausa") or set()
    for x in disp:
        x["bloccato"] = x["mac"] in bloccati
        p = profili.get(x["mac"])
        x["profilo"] = {"protezione": p["protezione"], "servizi": len(p["servizi"]), "orari": descrivi_orari(p["orari"]),
                        "nome": p["modello_nome"],
                        "in_pausa": x["mac"] in pausa} if p else None
        if x["wifi"]:
            x["wifi"]["tacche"] = qualita_segnale(x["wifi"].get("signal"))
    for a in aps:
        a["openwisp"] = next((d for d in stato["openwisp"] if _stesso_ap(d, a["nome"], a)), None)
        a["nel_gruppo_wifi"] = bool(a["openwisp"] and ctx.get("gruppo_wifi_id") and a["openwisp"].get("gruppo") == ctx["gruppo_wifi_id"])
    router = None
    if opn:
        mem = opn["risorse"].get("memory", {})
        router = {"nome": opn["info"].get("name"), "versione": (opn["info"].get("versions") or [""])[0],
                  "uptime": opn["tempo"].get("uptime"), "carico": opn["tempo"].get("loadavg"),
                  "ram_usata_mb": mem.get("used_frmt"), "ram_totale_mb": mem.get("total_frmt")}
    return JSONResponse({
        "internet": _wan(opn),
        "lan": _lan(opn),
        "router": router,
        "dispositivi": disp,
        "nomi_ap": ctx["reg"].nomi_ap(),
        "ap": sorted(aps, key=lambda a: a["nome"]),
        "openwisp": stato["openwisp"],
        "errori": stato["errori"],
        "certificati": stato["certificati"],
        "aggiornato": stato["aggiornato"],
        "adesso": time.time(),
    })


def _ap_mappa() -> dict[str, dict]:
    return {n: {"ip": urlsplit(a.url).hostname or "", "online": bool((stato["ap"].get(n) or {}).get("online"))}
            for n, a in (ctx.get("aps") or {}).items()}


def _arp() -> dict[str, str]:
    """{ip: mac} dalla tabella ARP di OPNsense: tiene tutti gli indirizzi, mentre un dispositivo ne mostra uno solo."""
    return {r["ip"]: r["mac"].lower() for r in (stato["dispositivi_opn"] or {}).get("arp", []) if r.get("ip") and r.get("mac") and not r.get("expired")}


def _vlan_mappate() -> list[dict]:
    """[{"tag","nome","rete"}] delle VLAN con un indirizzo su OPNsense: sono quelle che owlnest puo' raggiungere passando dal router."""
    out = []
    for i in (stato["opnsense"] or {}).get("interfacce", []):
        try:
            out.append({"tag": int(i["vlan_tag"]), "nome": i.get("description") or "", "rete": str(ipaddress.IPv4Interface(i["addr4"]).network)})
        except (KeyError, TypeError, ValueError):
            continue
    return sorted(out, key=lambda v: v["tag"])


def _scrivi_se_cambia(nome: str, v) -> None:
    """File per tools/ascolta_annunci.py: vlan.json (dove chiedere) e da_cercare.json (a chi manca ancora un nome)."""
    p = _porte_file(nome)
    if _json_o_none(p) != v:
        tmp = p.with_name(nome + ".tmp")
        tmp.write_text(json.dumps(v))
        tmp.replace(p)


def _scoperta() -> dict | None:
    """scoperta.json; oltre un router la scoperta non vede i MAC, quindi quelli mancanti si prendono dalla tabella ARP di OPNsense."""
    ris = _json_o_none(_porte_file("scoperta.json"))
    arp = _arp()
    for ip, h in ((ris or {}).get("host") or {}).items():
        if not h.get("mac") and arp.get(ip):
            h["mac"] = arp[ip]
    return ris


def _nodi_host() -> list[dict]:
    """Quello che ogni nodo Proxmox dice di se' (tools/nodo.py)."""
    return [n for p in sorted(_porte_file("x").parent.glob("nodo-*.json")) if (n := _json_o_none(p))]


def _inventario() -> dict | None:
    return cablaggio.unisci_inventario(_json_o_none(_porte_file("inventario.json")), _nodi_host())


async def controlla_cavi() -> None:
    """Rifa' la ricerca delle porte da solo quando un cavo si sposta."""
    if "guardia" not in ctx:
        ctx["guardia"], ctx["cavi"] = cablaggio.Guardia(_json_o_none(_porte_file("cablaggio.json"))), {}
    g, porte = ctx["guardia"], _json_o_none(_porte_file("porte.json"))
    async def cavi_ap(nome: str):
        try:
            d = await ctx["aps"][nome].call("network.device", "status")
            ctx["cavi"][nome] = [k for k, v in d.items() if v.get("devtype") in ("dsa", "ethernet") and v.get("carrier")]
        except Exception as e:   # noqa: BLE001 - AP spento o senza permesso: resta l'ultima lettura
            log.debug("cavi di %s non letti: %s", nome, e)
    await asyncio.gather(*(cavi_ap(n) for n in ctx["aps"]))
    arp = _arp()
    ip_rete = [a["ip"] for a in _ap_mappa().values()] + [v.get("ip") for v in ((porte or {}).get("switch") or {}).values()]
    apparati = {arp[i] for i in ip_rete if i in arp} | {arp[h["ip"]] for h in (_inventario() or {}).get("host") or [] if h.get("ip") in arp}
    f = cablaggio.firma(ctx["cavi"], _nodi_host(), apparati, g.nuova or g.vista)
    try:
        eta = time.time() - datetime.fromisoformat(porte["quando"]).timestamp()
    except (TypeError, KeyError, ValueError):
        eta = None
    if motivo := g.da_rifare(f, eta):
        if _avvia_porte("porte"):
            log.info("ricerca delle porte automatica: %s", motivo)
            g.fatta(f)
    if g.vista is not None:
        _scrivi_se_cambia("cablaggio.json", g.vista)


def _apparati(disp: list[dict]) -> dict[str, dict]:
    return nomi_unici.apparati(disp, _ap_mappa(), _json_o_none(_porte_file("porte.json")), _inventario())


def _nomi_scelti() -> tuple[dict, dict, dict]:
    reg: Registro = ctx["reg"]
    return reg.nomi_ap(), reg.nomi(), reg.nomi_vista()


_annunci_letti: dict = {"firma": None, "nomi": {}}


def _annunci() -> dict[str, tuple[str, str]]:
    """{mac: (nome annunciato, da dove viene)}; i file si rileggono solo quando cambiano, perche' l'elenco si ricalcola di continuo."""
    sc = _porte_file("scoperta.json")
    file = sorted(sc.parent.glob("annunci*.json"))
    firma = []
    for p in [sc, *file]:
        try:
            firma.append((str(p), p.stat().st_mtime_ns))
        except OSError:
            pass
    if firma != _annunci_letti["firma"]:
        _annunci_letti.update(firma=firma, nomi=nomi_unici.annunci(_json_o_none(sc), [_json_o_none(p) for p in file]))
    return _annunci_letti["nomi"]


def dispositivi_correnti() -> list[dict]:
    d_opn = stato["dispositivi_opn"] or {"leases": [], "static_hosts": [], "arp": []}
    clienti = [c for a in stato["ap"].values() for c in a.get("clienti", [])]
    disp = unisci_dispositivi(**d_opn, discovery=stato["discovery"], wifi_clients=clienti, nomi_dns=stato["nomi_dns"], annunci=_annunci())
    nomi_unici.applica(disp, _apparati(disp), *_nomi_scelti())
    return sorted(disp, key=lambda x: (not x["online"], x["nome"].lower()))


def rete_lan() -> str:
    for x in (stato["opnsense"] or {}).get("interfacce", []):
        if x.get("identifier") == "lan" and x.get("addr4"):
            return x["addr4"]
    raise ErroreAzione("rete LAN di OPNsense non ancora letta: riprova tra qualche secondo")


def in_pausa_adesso() -> set[str]:
    """MAC che in questo momento sono in un periodo senza Internet. Annota nel registro ogni cambio."""
    adesso = datetime.now()
    profili = ctx["reg"].profili()
    pausa = {m for m, p in profili.items() if p["orari"] and in_pausa(p["orari"], adesso)}
    prima = ctx.get("pausa")
    if prima is not None:
        for m in pausa - prima:
            ctx["reg"].annota(utente="orario", ip="-", azione="inizio pausa Internet", oggetto=m,
                              dettagli={"nome": profili[m]["nome"], "orari": descrivi_orari(profili[m]["orari"])}, esito="ok")
        for m in prima - pausa:
            ctx["reg"].annota(utente="orario", ip="-", azione="fine pausa Internet", oggetto=m,
                              dettagli={"nome": (profili.get(m) or {}).get("nome")}, esito="ok")
    ctx["pausa"] = pausa
    return pausa


async def allinea_adguard() -> dict:
    """Porta i client di AdGuard "owlnest <mac>" ai profili e agli IP attuali dei dispositivi."""
    ag: AdGuard | None = ctx.get("adguard")
    if not ag or stato["dispositivi_opn"] is None:
        return {}
    per_mac = {x["mac"]: x["ip"] for x in dispositivi_correnti()}
    attuali = {c["name"]: c for c in await ag.clienti() if c.get("name", "").startswith(config.ident() + " ")}
    voluti = {}
    for m, p in ctx["reg"].profili().items():
        nome = NOME_ADGUARD.format(mac=m)
        if not (p["protezione"] or p["servizi"]):
            continue
        ip = per_mac.get(m) or ((attuali.get(nome) or {}).get("ids") or [None])[0]
        if ip:
            voluti[nome] = client_adguard(m, ip, p["protezione"], p["servizi"])
    fatto = {"aggiunti": [], "aggiornati": [], "tolti": []}
    for nome, d in voluti.items():
        if nome not in attuali:
            await ag.aggiungi(d)
            fatto["aggiunti"].append(nome)
        elif not uguali_adguard(attuali[nome], d):
            await ag.aggiorna(nome, d)
            fatto["aggiornati"].append(nome)
    for nome in set(attuali) - set(voluti):
        await ag.elimina(nome)
        fatto["tolti"].append(nome)
    if any(fatto.values()):
        log.info("AdGuard allineato: %s", fatto)
    return fatto


async def allinea_blocchi() -> dict:
    """Porta l'alias owlnest_bloccati agli IP attuali dei MAC bloccati. Ritorna nuovi IP e revisione."""
    if stato["dispositivi_opn"] is None:
        return {}
    scr: Scrittura = ctx["scr"]
    per_mac = {x["mac"]: x["ip"] for x in dispositivi_correnti()}
    pausa = in_pausa_adesso()
    voluti = sorted({per_mac[m] for m in set(ctx["reg"].bloccati()) | pausa if per_mac.get(m)})
    attuali = sorted(await scr.contenuto_alias())
    if voluti == attuali:
        return {}
    nuovi = [ip for ip in voluti if ip not in attuali]

    async def fn():
        await scr.imposta_alias(voluti)
        chiuse = 0
        for ip in nuovi:
            chiuse += await scr.chiudi_connessioni(ip)
        return {"alias": voluti, "connessioni_chiuse": chiuse}

    r = await scr.in_sicurezza("allineamento blocchi", fn)
    log.info("blocchi allineati: %s", r)
    return {"nuovi_ip_bloccati": nuovi, "revisione_prima": r.get("revisione_prima")}


async def esegui(request: Request, u: str, azione: str, oggetto: str, dettagli: dict, fn) -> dict:
    """Esegue un'azione e la scrive nel registro, sia se riesce sia se fallisce."""
    reg: Registro = ctx["reg"]
    try:
        r = await fn()
    except (ErroreAzione, HTTPException) as e:
        msg = e.detail if isinstance(e, HTTPException) else str(e)
        reg.annota(utente=u, ip=ip_client(request), azione=azione, oggetto=oggetto, dettagli=dettagli, esito="errore", errore=msg)
        raise HTTPException(400, msg) from e
    except Exception as e:
        log.exception("%s %s", azione, oggetto)
        reg.annota(utente=u, ip=ip_client(request), azione=azione, oggetto=oggetto, dettagli=dettagli, esito="errore", errore=str(e)[:300])
        raise HTTPException(500, f"Errore imprevisto: {e}") from e
    reg.annota(utente=u, ip=ip_client(request), azione=azione, oggetto=oggetto, dettagli=dettagli, esito="ok",
               revisione_prima=(r or {}).get("revisione_prima"))
    return r or {}


@app.post("/api/dispositivo/{mac}/nome")
async def api_nome(mac: str, request: Request):
    u = scrittura(request)
    mac = valida_mac(mac)
    dati = await request.json()
    libero = valida_nome_libero(dati.get("nome", ""))
    scr: Scrittura = ctx["scr"]
    hosts = await scr.opn.rows("dnsmasq/settings/search_host")
    nome = nome_host(dati.get("nome_dns", ""), hosts, mac, libero)
    ip = None
    if dati.get("ip_fisso"):
        ip = valida_ip_lan(dati.get("ip", ""), rete_lan())
        altro = next((x for x in dispositivi_correnti() if x["ip"] == ip and x["mac"] != mac), None)
        if altro:
            raise HTTPException(400, f"L'IP {ip} è già usato da {altro['nome']} ({altro['mac']})")

    async def fn():
        r = await scr.in_sicurezza(f"nome {mac}", lambda: scr.imposta_host(mac, nome, ip))
        ctx["reg"].imposta_nome(mac, libero)
        stato["dispositivi_opn"] = await scr.opn.dispositivi()
        return r

    r = await esegui(request, u, "nome e IP fisso" if ip else "nome", mac, {"nome": libero, "nome_dns": nome, "ip": ip}, fn)
    return {"ok": True, "esito": r.get("esito"), "nome_dns": nome}


@app.post("/api/dispositivo/{mac}/blocco")
async def api_blocco(mac: str, request: Request):
    u = scrittura(request)
    mac = valida_mac(mac)
    dati = await request.json()
    blocca = bool(dati.get("bloccato"))
    reg: Registro = ctx["reg"]
    disp = next((x for x in dispositivi_correnti() if x["mac"] == mac), None)
    nome = disp["nome"] if disp else mac
    if blocca and disp and disp["ip"] and disp["ip"].split(".")[-1] == "1" and disp["ip"] == rete_lan().split("/")[0]:
        raise HTTPException(400, "Non si può bloccare il router")

    async def fn():
        prima = reg.bloccati()
        if blocca:
            reg.blocca(mac, nome)
        else:
            reg.sblocca(mac)
        try:
            r = await allinea_blocchi()
        except Exception:
            # Ripristina l'elenco: il database deve dire la verità su cosa è bloccato.
            if blocca and mac not in prima:
                reg.sblocca(mac)
            elif not blocca and mac in prima:
                reg.blocca(mac, prima[mac]["nome"] or nome)
            raise
        return {"esito": "ok", **r}

    await esegui(request, u, "blocca Internet" if blocca else "sblocca Internet", mac, {"nome": nome}, fn)
    return {"ok": True}


@app.get("/api/traffico")
async def api_traffico(request: Request, periodo: str = "24h"):
    utente(request)
    if periodo not in PERIODI:
        raise HTTPException(400, "Periodo non valido")
    livello, punti = PERIODI[periodo]
    try:
        d = await ctx["scr"].opn.get(f"diagnostics/systemhealth/get_system_health/wan-traffic/{livello}")
    except httpx.HTTPError as e:
        raise HTTPException(502, f"OPNsense non ha dato lo storico del traffico: {type(e).__name__}") from e
    return {"punti": serie_traffico(d, punti)}


@app.get("/api/volume")
async def api_volume(request: Request, oggi: float, ieri: float, settimana: float, mese: float):
    """Gli inizi dei periodi (secondi) li calcola il browser, che sa il fuso orario di chi guarda."""
    utente(request)
    try:
        d = await ctx["scr"].opn.get("diagnostics/systemhealth/get_system_health/wan-traffic/2")
    except httpx.HTTPError as e:
        raise HTTPException(502, f"OPNsense non ha dato lo storico del traffico: {type(e).__name__}") from e
    fine = time.time() + 3600
    return {"periodi": volumi(d, {"oggi": (oggi, fine), "ieri": (ieri, oggi), "settimana": (settimana, fine), "mese": (mese, fine)})}


@app.get("/api/diagnosi")
async def api_diagnosi(request: Request):
    """Verifica in sola lettura: una fonte che non risponde diventa una riga "non verificabile"."""
    utente(request)

    async def wifi():
        ow = _ow()
        g = await ow.gruppo(GRUPPO_WIFI)
        ospiti = await ow.template_id(config.ow_template_ospiti()) in (g.get("templates") or [])
        casa = leggi_opzioni((await ow.template(GRUPPO_WIFI)).get("config") or {})
        return {"sicurezza": casa["sicurezza"], "ospiti": ospiti}

    fonti = {"inoltri": ctx["inoltri"].elenco(), "vpn": ctx["vpn"].stato(), "firmware": ctx["sistema"].firmware(),
             "certificati": tutti_i_certificati(), "wifi": wifi()}
    letti = await asyncio.gather(*(asyncio.wait_for(f, 20) for f in fonti.values()), return_exceptions=True)
    opn = stato["opnsense"]
    ap = [{"nome": ctx["reg"].nomi_ap().get(n, n), "online": a.get("online"), "versione": a.get("versione"),
           "config": next((d.get("config") for d in stato["openwisp"] if _stesso_ap(d, n, a)), None)}
          for n, a in sorted(stato["ap"].items())]
    return {"righe": diagnosi(_wan(opn), _lan(opn), stato["errori"], ap, stato.get("openwrt_stabile"), **dict(zip(fonti, letti)))}


@app.get("/api/vlan")
async def api_vlan(request: Request):
    utente(request)
    try:
        note = ctx["reg"].note_vlan()
        return {"vlan": [{**v, "nota": note.get(v["tag"], "")} for v in await ctx["vlan"].elenco()]}
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 403:
            raise HTTPException(400, "Per gestire le VLAN l'utente API di OPNsense deve avere i privilegi VLAN e Assign network ports") from e
        raise HTTPException(502, "OPNsense non ha dato l'elenco delle VLAN") from e


def _porte_file(nome: str) -> Path:
    return Path(config.db()).parent / nome


def _json_o_none(p: Path):
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


@app.get("/api/porte")
async def api_porte(request: Request):
    """Risultato dell'ultima ricerca delle porte degli switch (la fa tools/sonda_porte.py)."""
    utente(request)
    return {"porte": _json_o_none(_porte_file("porte.json")), "stato": _json_o_none(_porte_file("porte_stato.json")),
            "riconosciuti": _json_o_none(_porte_file("riconosciuti.json")),
            "richiesta": _porte_file("porte_richiesta.json").exists()}


@app.get("/api/mappa")
async def api_mappa(request: Request):
    utente(request)
    try:
        lan = rete_lan()
    except ErroreAzione:
        lan = ""
    try:
        vlan = await ctx["vlan"].elenco()
    except Exception as e:   # OPNsense senza i privilegi VLAN: la mappa funziona lo stesso
        log.info("mappa: VLAN non lette: %s", e)
        vlan = []
    ssid_vlan = {}
    if ctx.get("ow"):
        try:
            ssid_vlan = {r["ssid"]: r["vlan"] for r in map(reti.leggi, await reti.elenco(ctx["ow"])) if r["vlan"]}
        except Exception as e:
            log.info("mappa: VLAN delle reti Wi-Fi non lette: %s", e)
    async def dall_ap(nome: str) -> dict:   # reti non create da owlnest (es. un SSID di prova): la VLAN si legge dall'AP
        try:
            w = (await _ubus(ctx["aps"][nome].call, "uci", "get", {"config": "wireless"})).get("values") or {}
            n = (await _ubus(ctx["aps"][nome].call, "uci", "get", {"config": "network"})).get("values") or {}
            return ssid_vlan_da_uci(w, n)
        except Exception as e:
            log.info("mappa: VLAN dell'AP %s non lette: %s", nome, e)
            return {}
    for d in await asyncio.gather(*(dall_ap(n) for n in ctx["aps"])):
        for k, v in d.items():
            ssid_vlan.setdefault(k, v)
    disp = dispositivi_correnti()
    m = costruisci_mappa(disp, _ap_mappa(), arp=_arp(), porte=_json_o_none(_porte_file("porte.json")), lan=lan, vlan=vlan, ssid_vlan=ssid_vlan,
                         riconosciuti=_json_o_none(_porte_file("riconosciuti.json")),
                         inventario=_inventario(), scoperta=_scoperta())
    nomi_unici.applica_mappa(m["nodi"], disp, _apparati(disp), *_nomi_scelti())   # dopo: la struttura usa i nomi interni
    return m


@app.post("/api/nome-vista")
async def api_nome_vista(request: Request):
    """Rinomina un dispositivo solo nel pannello (vuoto = nome originale). Non scrive niente su OPNsense o sull'apparato.

    Un access point ha un nome solo: rinominarlo da qui equivale a "rinomina" nella pagina Wi-Fi/AP."""
    u = scrittura(request)
    dati = await request.json()
    chiave, nome = str(dati.get("chiave", "")).strip().lower(), " ".join(str(dati.get("nome", "")).split())
    if not re.fullmatch(r"[0-9a-z:.\-_]{1,64}", chiave):
        raise HTTPException(400, "dispositivo non valido")
    if nome and (len(nome) > 63 or not nome.isprintable()):
        raise HTTPException(400, "Nome: fino a 63 caratteri")
    reg: Registro = ctx["reg"]
    a = _apparati(dispositivi_correnti()).get(chiave)
    if a and a["tipo"] == "ap":
        reg.rinomina_ap(a["nome"], valida_etichetta(nome, a["nome"], list(ctx["aps"]), reg.nomi_ap()))
    for k in a["chiavi"] if a else [chiave]:   # un nome salvato con un'altra chiave dello stesso apparato non deve restare
        reg.imposta_nome_vista(k, "")
    if nome and not (a and a["tipo"] == "ap"):
        reg.imposta_nome_vista(a["chiavi"][0] if a else chiave, nome)
    reg.annota(utente=u, ip=ip_client(request), azione="nome mostrato di un dispositivo", oggetto=chiave, dettagli={"nome": nome or "(originale)"}, esito="ok")
    return {"ok": True}


def _ip_o_vuoto(v) -> str:
    try:
        return str(ipaddress.ip_address(str(v or "")))
    except ValueError:
        return ""


def _avvia_porte(modo: str) -> int:
    """Scrive la richiesta per tools/sonda_porte.py; 0 se una ricerca e' gia' in corso o non c'e' nessuno da misurare."""
    if _porte_file("porte_richiesta.json").exists() or (_json_o_none(_porte_file("porte_stato.json")) or {}).get("in_corso"):
        return 0
    try:
        rete = ipaddress.ip_interface(rete_lan()).network
        in_lan = {m: ip for ip, m in _arp().items() if ipaddress.ip_address(ip) in rete}   # chi ha piu' indirizzi si misura da quello della LAN
    except (ErroreAzione, ValueError):
        in_lan = {}
    bersagli = [{"mac": x["mac"], "ip": in_lan.get(x["mac"], x["ip"]), "wifi": bool(x["wifi"])} for x in dispositivi_correnti() if x["online"] and x["ip"]]
    if bersagli:
        _porte_file("porte_richiesta.json").write_text(json.dumps({"bersagli": bersagli, "modo": modo, "wan": _ip_o_vuoto(_wan(stato["opnsense"]).get("gateway")), "ap": [{"nome": n, "ip": a["ip"]} for n, a in _ap_mappa().items() if a["online"]]}))
    return len(bersagli)


@app.post("/api/porte/avvia")
async def api_porte_avvia(request: Request):
    u = scrittura(request)
    try:
        modo = "nmap" if (await request.json()).get("modo") == "nmap" else "porte"
    except ValueError:
        modo = "porte"
    n = _avvia_porte(modo)
    if not n:
        raise HTTPException(409, "ricerca gia' in corso")
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="riconoscimento dispositivi (nmap)" if modo == "nmap" else "ricerca porte switch",
                      oggetto="", dettagli={"dispositivi": n}, esito="ok")
    return {"ok": True, "totale": n}


def _gestiti() -> list[str]:
    """Indirizzi che owlnest gia' gestisce da solo (switch, access point, OPNsense): la scoperta non li chiede come "da analizzare"."""
    ips = [v.get("ip") for v in ((_json_o_none(_porte_file("porte.json")) or {}).get("switch") or {}).values()]
    ips += [urlsplit(a.url).hostname for a in ctx["aps"].values()]
    ips.append(urlsplit(os.environ.get("OPNSENSE_URL", "")).hostname)
    out = []
    for i in filter(None, ips):
        try:
            out.append(socket.gethostbyname(i))   # gli AP e OPNsense possono essere indicati per nome
        except OSError:
            pass
    return out


def _accessi_noti() -> list[dict]:
    """Le credenziali che owlnest ha gia' (switch, OPNsense, access point): servono ai driver, passano solo dentro la richiesta e la sonda la cancella subito."""
    e, out = os.environ, []
    def add(url: str, driver: str, **campi) -> None:
        host = urlsplit(url).hostname if "//" in url else url
        try:
            out.append({"id": f"auto:{host}", "ip": socket.gethostbyname(host), "tipo": "web", "driver": driver, **campi})
        except (OSError, TypeError):
            pass
    for v in ("ZYXEL", "NETGEAR1", "NETGEAR2"):
        if e.get(f"SWITCH_{v}_URL"):
            add(e[f"SWITCH_{v}_URL"], "zyxel-xgs" if v == "ZYXEL" else "netgear-plus", password=e.get(f"SWITCH_{v}_PASSWORD", ""))
    if e.get("OPNSENSE_URL"):
        add(e["OPNSENSE_URL"], "opnsense", utente=e.get("OPNSENSE_KEY", ""), password=e.get("OPNSENSE_SECRET", ""))
    for a in ctx["aps"].values():
        add(a.url, "openwrt", utente=e.get("UBUS_HUB_USER", ""), password=getattr(a, "password", e.get("UBUS_HUB_PASSWORD", "")))
    for v in accessi_env.leggi(accessi_env.percorso_env()):   # quelli inseriti dalla scheda del dispositivo: sostituiscono i precedenti dello stesso IP
        out = [o for o in out if o["ip"] != v["ip"]]
        out.append({"id": f"env:{v['ip']}", "ip": v["ip"], "tipo": "web", "driver": v.get("driver", ""), "utente": v.get("utente", ""), "password": v.get("password", "")})
    return out


def _avvia_scoperta(richiesta: dict) -> None:
    if _porte_file("scoperta_richiesta.json").exists() or (_json_o_none(_porte_file("scoperta_stato.json")) or {}).get("in_corso"):
        raise HTTPException(409, "scoperta gia' in corso")
    _porte_file("scoperta_richiesta.json").write_text(json.dumps({**richiesta, "gestiti": _gestiti(), "accessi_noti": _accessi_noti()}))


@app.get("/api/scoperta")
async def api_scoperta(request: Request):
    utente(request)
    ris = _scoperta() or {}
    cred = _json_o_none(_porte_file("credenziali.json")) or []
    esiti = ris.get("esiti") or {}
    da = []
    for ip in ris.get("da_analizzare") or []:
        h = ris["host"][ip]
        da.append({"ip": ip, "mac": h.get("mac", ""), "produttore": h.get("produttore", ""), "tipo": h.get("tipo", ""), "os": h.get("os", ""),
                   "metodi": h.get("analizzabile_con", []), "pagina": next(iter(h.get("web") or []), {}),
                   "nome": nomi_unici.annunciato(h)})
    return {"stato": _json_o_none(_porte_file("scoperta_stato.json")), "richiesta": _porte_file("scoperta_richiesta.json").exists(),
            "quando": ris.get("quando"), "host": len(ris.get("host") or {}), "da_analizzare": da,
            "credenziali": [{"id": c["id"], "ip": c["ip"], "tipo": c["tipo"], "utente": c.get("utente", ""), "esito": esiti.get(c["id"])} for c in cred]}


DRIVER_NOMI = ("zyxel-xgs", "netgear-plus", "opnsense", "openwrt")   # shortcut: elenco fisso, i driver stanno in tools/ (non nell'immagine); aggiornarlo se ne arriva uno


@app.get("/api/accessi")
async def api_accessi(request: Request):
    """Gli accessi salvati nel .env, senza password, con l'esito dell'ultima analisi."""
    utente(request)
    esiti = (_json_o_none(_porte_file("scoperta.json")) or {}).get("esiti") or {}
    return {"driver": DRIVER_NOMI, "scrivibile": os.access(accessi_env.percorso_env(), os.W_OK),
            "accessi": [{"ip": v["ip"], "driver": v.get("driver", ""), "utente": v.get("utente", ""), "esito": esiti.get(v["id"]),
                         "ha_password": bool(v.get("password")), "configurato": v["id"].startswith("auto:")} for v in _accessi_noti()]}


@app.post("/api/accessi")
async def api_accessi_salva(request: Request):
    """Salva ip, utente e password di un dispositivo nel .env e prova subito l'accesso."""
    u = scrittura(request)
    dati = await request.json()
    try:
        ip = str(ipaddress.ip_address(str(dati.get("ip", "")).strip()))
    except ValueError as e:
        raise HTTPException(400, "indirizzo non valido") from e
    driver, nome_utente, password = str(dati.get("driver", "")), str(dati.get("utente", ""))[:64], str(dati.get("password", ""))[:128]
    if driver and driver not in DRIVER_NOMI:
        raise HTTPException(400, "driver sconosciuto")
    try:
        accessi_env.salva(accessi_env.percorso_env(), ip, driver, nome_utente, password)
    except FileNotFoundError as e:
        raise HTTPException(409, "il file .env non e' montato nel contenitore: vedi docker-compose.yml") from e
    except PermissionError as e:
        raise HTTPException(409, "il file .env non e' scrivibile dal contenitore") from e
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="accesso a un dispositivo salvato", oggetto=ip, dettagli={"driver": driver or "automatico", "utente": nome_utente}, esito="ok")
    try:
        _avvia_scoperta({"solo": [ip]})
        return {"ok": True, "avviata": True}
    except HTTPException:   # una scoperta e' gia' in corso: l'accesso e' salvato e sara' usato alla prossima
        return {"ok": True, "avviata": False}


def _dati_driver(ip: str) -> dict:
    return (((_json_o_none(_porte_file("scoperta.json")) or {}).get("host") or {}).get(ip) or {}).get("driver", {}).get("dati") or {}


@app.get("/api/vlan-porte")
async def api_vlan_porte(request: Request, ip: str):
    """Porte e VLAN di un apparato, come le ha lette il suo driver nell'ultima scoperta (senza password)."""
    utente(request)
    d = _dati_driver(ip)
    return {"info": d.get("info", {}), "porte": d.get("porte", []), "vlan": d.get("vlan", []), "vlan_per_porta": d.get("vlan_per_porta"), "scrive": bool(d.get("scrive_vlan"))}


async def _permesso_vlan(request: Request, u: str, ip: str) -> int:
    """Se l'AP e' in OpenWISP gli fa avere il permesso di cambiare le VLAN. Ritorna per quanti secondi vale la pena aspettarlo; 0 = si prova e basta."""
    d = next((x for x in stato.get("openwisp") or [] if x.get("ip") == ip), None)
    if not ctx.get("ow") or not d:
        return 0
    try:
        await permesso_vlan.consegna(ctx["ow"], d["id"], ip)
    except Exception as e:   # noqa: BLE001 - l'AP puo' avere gia' il permesso: se manca lo dice il driver
        log.warning("permesso VLAN %s: %s", ip, e)
        ctx["reg"].annota(utente=u, ip=ip_client(request), azione="permesso VLAN all'AP", oggetto=ip, dettagli={}, esito="errore", errore=str(e)[:300])
        return 0
    return permesso_vlan.ATTESA


@app.post("/api/vlan-porte")
async def api_vlan_porte_imposta(request: Request):
    """VLAN senza tag e con tag di una porta di un apparato gestito: la sonda la scrive e rilegge lo stato."""
    u = scrittura(request)
    dati = await request.json()
    try:
        ip = str(ipaddress.ip_address(str(dati.get("ip", "")).strip()))
        porta, pvid = int(dati["porta"]), int(dati["pvid"])
        tagged = sorted({int(x) for x in dati.get("tagged") or []})
    except (ValueError, KeyError, TypeError) as e:
        raise HTTPException(400, "dati non validi") from e
    if not all(1 <= v <= 4094 for v in [pvid, *tagged]):
        raise HTTPException(400, "le VLAN vanno da 1 a 4094")
    d = _dati_driver(ip)
    p = next((x for x in d.get("porte", []) if x["n"] == porta), None)
    if not d.get("scrive_vlan") or p is None:
        raise HTTPException(409, (d.get("info") or {}).get("nota_vlan") or "questo apparato non si imposta da qui, oppure non e' stato ancora letto")
    if p["su"] and not dati.get("conferma"):
        raise HTTPException(409, "la porta ha un cavo collegato, cambiarle la VLAN puo' interrompere il collegamento")
    acc = [a for a in _accessi_noti() if a["ip"] == ip]
    if not acc:
        raise HTTPException(409, "nessun accesso salvato per questo apparato")
    if _porte_file("scoperta_richiesta.json").exists() or (_json_o_none(_porte_file("scoperta_stato.json")) or {}).get("in_corso"):
        raise HTTPException(409, "la sonda e' occupata, riprova fra poco")
    attesa = await _permesso_vlan(request, u, ip) if acc[0].get("driver") == "openwrt" else 0
    id_ = secrets.token_hex(4)
    _porte_file("scoperta_azione.json").unlink(missing_ok=True)
    _porte_file("scoperta_richiesta.json").write_text(json.dumps({"azione": {"id": id_, "tipo": "vlan_porta", "ip": ip, "porta": porta, "pvid": pvid, "tagged": tagged, "attesa_permesso": attesa}, "accessi_noti": acc}))
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="VLAN di una porta", oggetto=f"{ip} porta {porta}", dettagli={"senza_tag": pvid, "con_tag": tagged}, esito="richiesta")
    return {"ok": True, "id": id_}


@app.get("/api/vlan-porte/esito")
async def api_vlan_porte_esito(request: Request):
    utente(request)
    return _json_o_none(_porte_file("scoperta_azione.json")) or {}


@app.post("/api/scoperta/avvia")
async def api_scoperta_avvia(request: Request):
    u = scrittura(request)
    try:
        dati = await request.json()
    except ValueError:
        dati = {}
    try:
        reti_ = [str(ipaddress.ip_network(r.strip(), strict=False)) for r in dati.get("reti") or []]
    except ValueError as e:
        raise HTTPException(400, f"rete non valida: {e}") from e
    _avvia_scoperta({"reti": reti_, "vlan": [v["rete"] for v in _vlan_mappate()], "ascolto": 45, "max_minuti": min(int(dati.get("max_minuti") or 180), 1440)})
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="scoperta della rete", oggetto="", dettagli={"reti": reti_ or ["locali", *(v["rete"] for v in _vlan_mappate())]}, esito="ok")
    return {"ok": True}


@app.post("/api/scoperta/credenziali")
async def api_scoperta_credenziali(request: Request):
    """Salva utente e password (o community SNMP) di un dispositivo e lancia subito l'analisi di quel dispositivo."""
    u = scrittura(request)
    dati = await request.json()
    ip, tipo = str(dati.get("ip", "")).strip(), dati.get("tipo")
    try:
        if ip != "*":
            ip = str(ipaddress.ip_address(ip))
    except ValueError as e:
        raise HTTPException(400, "indirizzo non valido") from e
    if tipo not in ("ssh", "snmp", "web"):
        raise HTTPException(400, "tipo non valido")
    voce = {"id": secrets.token_hex(6), "ip": ip, "tipo": tipo, "utente": str(dati.get("utente", ""))[:64],
            "password": str(dati.get("password", ""))[:128], "community": str(dati.get("community", ""))[:64]}
    if tipo in ("ssh", "web") and not voce["password"] or tipo == "ssh" and not voce["utente"]:
        raise HTTPException(400, "servono utente e password")
    if tipo == "snmp" and not voce["community"]:
        raise HTTPException(400, "serve la community")
    p = _porte_file("credenziali.json")
    cred = _json_o_none(p) or []
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # le password degli apparati: solo root, mai restituite dall'API
    with os.fdopen(fd, "w") as f:
        json.dump([*cred, voce], f)
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="credenziali di un dispositivo", oggetto=ip, dettagli={"tipo": tipo, "utente": voce["utente"]}, esito="ok")
    if ip != "*":
        _avvia_scoperta({"solo": [ip]})
    return {"ok": True, "id": voce["id"]}


@app.post("/api/scoperta/credenziali/{cid}/elimina")
async def api_scoperta_credenziali_elimina(cid: str, request: Request):
    u = scrittura(request)
    p = _porte_file("credenziali.json")
    cred = _json_o_none(p) or []
    p.write_text(json.dumps([c for c in cred if c["id"] != cid]))
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="credenziali eliminate", oggetto=cid, dettagli={}, esito="ok")
    return {"ok": True}


@app.post("/api/vlan")
async def api_vlan_nuova(request: Request):
    u = scrittura(request)
    dati = await request.json()
    conferma_codice(request, dati)
    nome, tag = str(dati.get("nome", "")).strip(), str(dati.get("tag", "")).strip()

    def annota(passo: str) -> None:  # se si interrompe, il registro dice fin dove era arrivata
        ctx["reg"].annota(utente=u, ip=ip_client(request), azione="nuova VLAN: passo", oggetto=tag, dettagli={"passo": passo}, esito="ok")

    async def fn():
        return await ctx["scr"].in_sicurezza(f"VLAN {tag}", lambda: ctx["vlan"].crea(tag, nome, dati.get("sottorete", ""), annota))

    r = await esegui(request, u, "nuova VLAN", tag, {"nome": nome, "sottorete": dati.get("sottorete")}, fn)
    return {"ok": True, "tag": r["tag"], "indirizzo": r["indirizzo"]}


@app.post("/api/vlan/{tag}/nota")
async def api_vlan_nota(tag: int, request: Request):
    u = scrittura(request)
    nota = str((await request.json()).get("nota", "")).strip()
    if not 2 <= tag <= 4094 or len(nota) > 60 or not nota.isprintable():
        raise HTTPException(400, "Il commento è di al massimo 60 caratteri")
    ctx["reg"].imposta_nota_vlan(tag, nota)
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="commento VLAN", oggetto=str(tag), dettagli={"nota": nota}, esito="ok")
    return {"ok": True}


@app.post("/api/vlan/{tag}/elimina")
async def api_vlan_elimina(tag: int, request: Request):
    u = scrittura(request)
    conferma_codice(request, await request.json())

    async def fn():
        if ctx.get("ow") and any(tag in (r["vlan"], *r.get("vlans", ())) for r in map(reti.leggi, await reti.elenco(ctx["ow"]))):
            raise ErroreAzione("Una rete Wi‑Fi usa questa VLAN: elimina prima la rete")
        return await ctx["scr"].in_sicurezza(f"rimozione VLAN {tag}", lambda: ctx["vlan"].elimina(tag))

    await esegui(request, u, "elimina VLAN", str(tag), {}, fn)
    ctx["reg"].imposta_nota_vlan(tag, "")
    return {"ok": True}


@app.get("/api/ipv6")
async def api_ipv6(request: Request):
    utente(request)
    try:
        return {"reti": await ctx["ipv6"].elenco()}
    except httpx.HTTPError as e:
        raise HTTPException(502, "OPNsense non ha dato lo stato di IPv6") from e


@app.post("/api/ipv6/{ident}")
async def api_ipv6_salva(ident: str, request: Request):
    u = scrittura(request)
    dati = await request.json()
    conferma_codice(request, dati)
    acceso = bool(dati.get("acceso"))

    async def fn():
        return await ctx["scr"].in_sicurezza("IPv6 interno", lambda: ctx["ipv6"].imposta(ident, acceso))

    r = await esegui(request, u, "accendi IPv6" if acceso else "spegni IPv6", ident, {}, fn)
    return {"ok": True, "rete": r["rete"]}


@app.get("/api/dhcp")
async def api_dhcp(request: Request):
    utente(request)
    try:
        return {"range": await ctx["dhcp"].elenco()}
    except httpx.HTTPError as e:
        raise HTTPException(502, "OPNsense non ha dato l'elenco dei range DHCP") from e


@app.post("/api/dhcp/{uuid}")
async def api_dhcp_salva(uuid: str, request: Request):
    u = scrittura(request)
    dati = await request.json()
    conferma_codice(request, dati)
    nuovo = {k: str(dati.get(k, "")).strip() for k in ("inizio", "fine", "durata")}

    async def fn():
        return await ctx["scr"].in_sicurezza("range DHCP", lambda: ctx["dhcp"].salva(uuid, **nuovo))

    r = await esegui(request, u, "range DHCP", uuid, nuovo, fn)
    return {"ok": True, "interfaccia": r["interfaccia"]}


@app.get("/api/eventi")
async def api_eventi(request: Request):
    utente(request)
    ow = _ow()
    letti = {}
    for chiave, path in (("sessioni", "monitoring/wifi-session/?page_size=100"),
                         ("notifiche", "notifications/notification/?page_size=50")):
        try:
            r = await ow.c.get(path)
            r.raise_for_status()
            letti[chiave] = r.json().get("results", [])
        except httpx.HTTPError as e:
            raise HTTPException(502, f"OpenWISP non ha dato gli eventi: {type(e).__name__}") from e
    nomi = {**{m: n for m, (n, _) in _annunci().items()}, **ctx["reg"].nomi(), **{x["mac"]: x["nome"] for x in dispositivi_correnti()}}
    scelti = ctx["reg"].nomi_ap()   # OpenWISP puo' conoscere l'AP con il suo MAC: si riporta al nome mostrato
    nomi_ap = {**scelti, **{d["nome"]: scelti.get(n, n) for n, a in stato["ap"].items() for d in stato["openwisp"] if _stesso_ap(d, n, a)}}
    return {"eventi": eventi(letti["sessioni"], letti["notifiche"], nomi, nomi_ap)}


@app.get("/api/registro")
async def api_registro(request: Request):
    utente(request)
    return {"azioni": ctx["reg"].ultime(200)}


def conferma_codice(request: Request, dati: dict) -> None:
    """Per le azioni delicate (VPN, aggiornamento, backup): serve un codice 2FA nuovo, anche da loggati."""
    ip = ip_client(request)
    adesso = time.time()
    recenti = [x for x in tentativi.get(ip, []) if adesso - x < 300]
    if len(recenti) >= 5:
        raise HTTPException(429, "Troppi tentativi: riprova tra qualche minuto")
    cod = str(dati.get("codice", "")).strip().replace(" ", "")
    segreto = os.environ.get("OWLNEST_TOTP_SECRET", "")
    if not (segreto and totp.verifica(segreto, cod) and cod not in codici_usati):
        tentativi[ip] = recenti + [adesso]
        raise HTTPException(400, "Codice dell'app di autenticazione errato o già usato")
    codici_usati[cod] = adesso


# --- porte aperte -------------------------------------------------------------
def _nomi_per_ip() -> dict[str, str]:
    """{ip: nome mostrato} con le stesse regole delle altre pagine."""
    disp = dispositivi_correnti()
    scelti = _nomi_scelti()
    out = {x["ip"]: x["nome"] for x in sorted(disp, key=lambda x: x["online"]) if x.get("ip")}   # a pari indirizzo vale chi e' acceso
    return {**out, **{k: nomi_unici._nome(a, {}, *scelti) for k, a in _apparati(disp).items() if re.fullmatch(r"[0-9.]+", k)}}


def _password_note() -> list[dict]:
    """Le password che owlnest usa per entrare negli apparati. "uso" dice a che serve quella di un utente creato apposta per owlnest."""
    nomi, out = _nomi_per_ip(), []
    for v in _accessi_noti():
        auto, driver = v["id"].startswith("auto:"), v.get("driver", "")
        uso = "api" if driver == "opnsense" else "" if not auto or driver != "openwrt" else "condivisa" if v.get("password") == os.environ.get("UBUS_HUB_PASSWORD") else "servizio"
        out.append({"nome": nomi.get(v["ip"], ""), "indirizzo": v["ip"], "driver": driver, "utente": v.get("utente", ""), "password": v.get("password", ""), "uso": uso})
    for c in _json_o_none(_porte_file("credenziali.json")) or []:
        out.append({"nome": "" if c["ip"] == "*" else nomi.get(c["ip"], ""), "indirizzo": c["ip"], "driver": "", "utente": c.get("utente", ""),
                    "password": c.get("password") or c.get("community", ""), "uso": c["tipo"]})
    if os.environ.get("ADGUARD_PASSWORD"):
        out.append({"nome": "AdGuard Home", "indirizzo": urlsplit(os.environ.get("ADGUARD_URL", "")).netloc, "driver": "",
                    "utente": os.environ.get("ADGUARD_USER", ""), "password": os.environ["ADGUARD_PASSWORD"], "uso": ""})
    return out


@app.post("/api/password/mostra")
async def api_password_mostra(request: Request, response: Response):
    """Tutte le password degli apparati, con un codice 2FA nuovo. Nel registro va solo che sono state mostrate."""
    u = scrittura(request)
    conferma_codice(request, await request.json())
    try:
        mie = promemoria.leggi(_porte_file("password.json"))
    except (OSError, ValueError) as e:
        raise HTTPException(500, "il file delle password salvate non si legge: non è stato toccato") from e
    note = _password_note()
    coperti = {v["indirizzo"] for v in mie}
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="password degli apparati mostrate", oggetto="", dettagli={}, esito="ok")
    response.headers["Cache-Control"] = "no-store"
    return {"mie": mie, "note": [v for v in note if v["password"] or v["indirizzo"] not in coperti]}


@app.post("/api/password")
async def api_password_salva(request: Request):
    """Aggiunge o cambia una password scritta dall'utente. Non la manda all'apparato."""
    u = scrittura(request)
    dati = await request.json()
    vid = str(dati.get("id") or "")
    try:
        voce = promemoria.pulisci(dati)
        nuovo = promemoria.salva(_porte_file("password.json"), voce, vid)
    except KeyError as e:
        raise HTTPException(404, "questa password non c'è più") from e
    except json.JSONDecodeError as e:
        raise HTTPException(500, "il file delle password salvate non si legge: non è stato toccato") from e
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    except OSError as e:
        raise HTTPException(500, "non riesco a scrivere il file delle password") from e
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="password di un apparato salvata", oggetto=voce["nome"], dettagli={"utente": voce["utente"]}, esito="ok")
    return {"ok": True, "id": nuovo}


@app.post("/api/password/{vid}/elimina")
async def api_password_elimina(vid: str, request: Request):
    u = scrittura(request)
    try:
        nome = promemoria.elimina(_porte_file("password.json"), vid)
    except KeyError as e:
        raise HTTPException(404, "questa password non c'è più") from e
    except (OSError, ValueError) as e:
        raise HTTPException(500, "il file delle password salvate non si legge: non è stato toccato") from e
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="password di un apparato eliminata", oggetto=nome, dettagli={}, esito="ok")
    return {"ok": True}


@app.get("/api/inoltri")
async def api_inoltri(request: Request):
    utente(request)
    return {"inoltri": await ctx["inoltri"].elenco()}


@app.post("/api/inoltri")
async def api_inoltro_nuovo(request: Request):
    u = scrittura(request)
    dati = await request.json()
    mac = valida_mac(dati.get("mac", ""))
    proto = str(dati.get("protocollo", "")).lower()
    if proto not in PROTOCOLLI:
        raise HTTPException(400, "Protocollo non valido")
    est = valida_porta(dati.get("porta_esterna"))
    interna = valida_porta(dati.get("porta_interna") or est)
    descr = valida_descrizione(dati.get("descrizione", ""))
    disp = next((x for x in dispositivi_correnti() if x["mac"] == mac), None)
    if not disp or not disp.get("ip"):
        raise HTTPException(400, "Dispositivo sconosciuto o senza indirizzo IP")
    if not disp.get("ip_fisso"):
        raise HTTPException(400, f"Prima dai un IP fisso a {disp['nome']} (Rete domestica → dispositivo): "
                                 "altrimenti la porta si perde quando l'IP cambia")
    if disp["ip"] == rete_lan().split("/")[0]:
        raise HTTPException(400, "Non si può inoltrare una porta al router stesso")
    inol: Inoltri = ctx["inoltri"]
    riservate = {}
    try:
        srv = await ctx["vpn"].server()
        riservate[int(srv["porta"])] = f"dalla VPN WireGuard ({srv['nome']})"
    except (ErroreAzione, TypeError, ValueError):
        pass
    if c := await inol.conflitto(proto, est, riservate):
        raise HTTPException(400, f"Non posso: {c}")
    scr: Scrittura = ctx["scr"]
    dettagli = {"nome": disp["nome"], "ip": disp["ip"], "protocollo": proto, "porta_esterna": est,
                "porta_interna": interna, "descrizione": descr}

    async def fn():
        return await scr.in_sicurezza(f"apri porta {est}", lambda: inol.aggiungi(
            protocollo=proto, porta_esterna=est, ip=disp["ip"], porta_interna=interna, descrizione=descr))

    await esegui(request, u, "apri porta", f"{proto.upper()} {est}", dettagli, fn)
    return {"ok": True}


@app.post("/api/inoltri/{uuid}/{azione}")
async def api_inoltro_azione(uuid: str, azione: str, request: Request):
    u = scrittura(request)
    inol: Inoltri = ctx["inoltri"]
    scr: Scrittura = ctx["scr"]
    if azione == "elimina":
        fn_mod, nome = (lambda: inol.elimina(uuid)), "chiudi porta"
    elif azione == "attivo":
        attivo = bool((await request.json()).get("attivo"))
        fn_mod, nome = (lambda: inol.attiva(uuid, attivo)), "riattiva porta" if attivo else "sospendi porta"
    else:
        raise HTTPException(404, "azione sconosciuta")

    r = await inol.regola(uuid)
    oggetto = f"{r['protocollo'].upper()} {r['porta_esterna']}"

    async def fn():
        return await scr.in_sicurezza(f"{nome} {oggetto}", fn_mod)

    await esegui(request, u, nome, oggetto, {"descrizione": r["descrizione"], "ip": r["ip"]}, fn)
    return {"ok": True}


# --- VPN ------------------------------------------------------------------------
@app.get("/api/vpn")
async def api_vpn(request: Request):
    utente(request)
    return await ctx["vpn"].stato()


@app.post("/api/vpn")
async def api_vpn_nuovo(request: Request):
    u = scrittura(request)
    dati = await request.json()
    conferma_codice(request, dati)
    nome = valida_nome_vpn(dati.get("nome", ""))
    tutto = bool(dati.get("tutto_traffico"))
    vpn: VPN = ctx["vpn"]
    scr: Scrittura = ctx["scr"]
    lan = rete_lan()
    risultato: dict = {}

    async def fn():
        r = await scr.in_sicurezza(f"VPN {nome}", lambda: vpn.aggiungi(nome, tutto, lan))
        risultato.update(r)
        return {k: v for k, v in r.items() if not k.startswith("_")}

    await esegui(request, u, "nuovo dispositivo VPN", nome, {"tutto_traffico": tutto}, fn)
    conf = risultato["_conf"]
    return {"ok": True, "nome": nome, "indirizzo": risultato.get("indirizzo"), "conf": conf, "qr": qr_svg(conf)}


@app.post("/api/vpn/{uuid}/{azione}")
async def api_vpn_azione(uuid: str, azione: str, request: Request):
    u = scrittura(request)
    vpn: VPN = ctx["vpn"]
    scr: Scrittura = ctx["scr"]
    risultato: dict = {}
    if azione == "nuovo-file":  # crea una credenziale nuova: serve il codice 2FA, come alla creazione
        dati = await request.json()
        conferma_codice(request, dati)
        lan = rete_lan()

        async def fn_mod():
            risultato.update(await vpn.rigenera(uuid, bool(dati.get("tutto_traffico")), lan))
            return {k: v for k, v in risultato.items() if not k.startswith("_")}

        nome = "nuovo file VPN"
    elif azione == "elimina":
        fn_mod, nome = (lambda: vpn.elimina(uuid)), "elimina dispositivo VPN"
    elif azione == "attivo":
        attivo = bool((await request.json()).get("attivo"))
        fn_mod, nome = (lambda: vpn.attiva(uuid, attivo)), "riattiva dispositivo VPN" if attivo else "sospendi dispositivo VPN"
    else:
        raise HTTPException(404, "azione sconosciuta")

    c = await vpn.cliente(uuid)

    async def fn():
        return await scr.in_sicurezza(f"{nome} {c.get('name')}", fn_mod)

    await esegui(request, u, nome, c.get("name") or uuid, {"indirizzo": c.get("tunneladdress")}, fn)
    if azione == "nuovo-file":
        conf = risultato["_conf"]
        return {"ok": True, "nome": risultato["nome"], "conf": conf, "qr": qr_svg(conf)}
    return {"ok": True}


# --- aggiornamenti e backup -----------------------------------------------------
@app.get("/api/sistema")
async def api_sistema(request: Request):
    utente(request)
    s: Sistema = ctx["sistema"]
    ap = [{"nome": a["nome"], "online": a.get("online"), "versione": a.get("versione"), "modello": a.get("modello")}
          for a in sorted(stato["ap"].values(), key=lambda a: a["nome"])]
    stabile = stato.get("openwrt_stabile")
    for a in ap:
        m = re.search(r"OpenWrt (\d+\.\d+\.\d+)", a["versione"] or "")
        a["ultima"] = stabile
        a["da_aggiornare"] = bool(m and stabile and _ver(m[1]) < _ver(stabile))
    return {"firmware": await s.firmware(), "revisioni": (await s.revisioni())[:30], "ap": ap}


def _ver(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


@app.post("/api/sistema/cerca")
async def api_sistema_cerca(request: Request):
    scrittura(request)
    await ctx["sistema"].cerca()
    return {"ok": True}


@app.post("/api/sistema/aggiorna")
async def api_sistema_aggiorna(request: Request):
    u = scrittura(request)
    conferma_codice(request, await request.json())
    s: Sistema = ctx["sistema"]
    await esegui(request, u, "aggiorna OPNsense", "firmware", {}, s.aggiorna)
    return {"ok": True}


@app.post("/api/backup")
async def api_backup(request: Request):
    u = scrittura(request)
    conferma_codice(request, await request.json())
    s: Sistema = ctx["sistema"]
    contenuto: dict = {}

    async def fn():
        contenuto["xml"], contenuto["nome"] = await s.scarica()
        return {}

    await esegui(request, u, "scarica backup", "config.xml", {}, fn)
    nome = re.sub(r"[^A-Za-z0-9._-]", "_", contenuto["nome"])
    return Response(contenuto["xml"], media_type="application/xml",
                    headers={"Content-Disposition": f'attachment; filename="{nome}"', "Cache-Control": "no-store"})


# --- fase 3: Wi‑Fi centralizzato e azioni sugli AP ------------------------------
def _ow() -> OpenWISP:
    if not ctx.get("ow"):
        raise HTTPException(400, "OpenWISP non configurato")
    return ctx["ow"]


async def _ubus(fn, *args):
    """Esegue un'azione ubus traducendo gli errori dell'AP in messaggi per l'utente."""
    try:
        return await fn(*args)
    except PermissionError as e:
        raise ErroreAzione("Questo access point è in sola lettura per owlnest (manca il gruppo ACL owlnest-act)") from e
    except (RuntimeError, OSError, httpx.HTTPError) as e:
        raise ErroreAzione(f"L'access point non ha eseguito l'azione: {type(e).__name__} {e}") from e


@app.get("/api/wifi")
async def api_wifi(request: Request):
    utente(request)
    g = await _ow().gruppo(GRUPPO_WIFI)
    c = g.get("context") or {}
    ssid, chiave = c.get(K_ssid, ""), c.get(K_wifi_key, "")
    membri = []
    for d in stato["openwisp"]:
        if d.get("gruppo") != g["id"]:
            continue
        nome, a = next(((k, v) for k, v in stato["ap"].items() if _stesso_ap(d, k, v)), (d["nome"], {}))
        membri.append({"nome": nome, "config": d.get("config"), "online": a.get("online", False),
                       "radio": [r for r in a.get("radio", []) if r.get("ssid") == ssid]})
    cfg = (await _ow().template(GRUPPO_WIFI)).get("config") or {}
    o = leggi_opzioni(cfg)
    roaming = any((i.get("wireless") or {}).get("ieee80211r") for i in cfg.get("interfaces", []))
    return {"ssid": ssid, "chiave": chiave, "membri": membri, **o,
            "roaming": roaming, "qr": qr_svg(qr_wifi(ssid, chiave, o["nascosta"])) if ssid and chiave else None}


@app.post("/api/wifi")
async def api_wifi_imposta(request: Request):
    u = scrittura(request)
    dati = await request.json()
    ssid = valida_ssid(dati.get("ssid", ""))
    ow = _ow()
    g = await ow.gruppo(GRUPPO_WIFI)
    vecchio = g.get("context") or {}
    chiave = valida_chiave(dati["chiave"]) if dati.get("chiave") else vecchio.get(K_wifi_key, "")
    if not chiave:
        raise HTTPException(400, "Serve una password Wi‑Fi")
    t = await ow.template(GRUPPO_WIFI)
    prima = leggi_opzioni(t.get("config") or {})
    o = valida_opzioni(dati, prima)
    dettagli = {"ssid_prima": vecchio.get(K_ssid), "ssid": ssid, **o,
                "password_cambiata": chiave != vecchio.get(K_wifi_key)}  # mai la password nel registro

    async def fn():
        await ow.imposta_contesto(g, {**vecchio, K_ssid: ssid, K_wifi_key: chiave})
        nuova = applica_opzioni(t["config"], o)
        if nuova != t["config"]:
            await ow.imposta_config_template(t["id"], nuova)
        stato["openwisp"] = await ow.dispositivi()
        return {}

    await esegui(request, u, "Wi‑Fi principale", GRUPPO_WIFI, dettagli, fn)
    return {"ok": True}


def _ap_openwisp() -> list[tuple[str, dict]]:
    """(nome owlnest, dispositivo OpenWISP) degli AP di owlnest registrati in OpenWISP."""
    out = []
    for nome, a in stato["ap"].items():
        d = next((x for x in stato["openwisp"] if _stesso_ap(x, nome, a)), None)
        if d:
            out.append((nome, d))
    return out


@app.get("/api/reti")
async def api_reti(request: Request):
    utente(request)
    ow = _ow()
    modelli = await reti.elenco(ow)
    ap, config_ap = [], {}
    tutti = await ow._tutti("controller/template/")
    for n, d in _ap_openwisp():
        c, templates = await reti.templates_di(ow, d["id"]) if d.get("config") else ({}, [])
        config_ap[n] = c
        ap.append({"nome": n, "id": d["id"], "config": d.get("config"), "gruppo": d.get("gruppo"), "reti": templates})
    g = await ow.gruppo(GRUPPO_WIFI)
    casa = [x["nome"] for x in ap if x["gruppo"] == g["id"]]
    c = g.get("context") or {}
    fisse = [{"ssid": c.get(K_ssid), "tipo": "casa", "ap": casa}]
    attiva = await ow.template_id(config.ow_template_ospiti()) in (g.get("templates") or [])
    fisse.append({"ssid": c.get(K_ospiti_ssid), "tipo": "ospiti", "ap": casa if attiva else [], "attiva": attiva})
    nostre = [reti.leggi(t) for t in modelli]

    async def vede(nome: str) -> bool | None:  # None = non si sa (AP spento o LAN non ancora letta)
        u = ctx.get("aps", {}).get(nome)
        try:
            return await u.vede_vlan(rete_lan()) if u else None
        except Exception as e:
            log.warning("%s: raggiungibilità VLAN non letta: %s", nome, e)
            return None

    for x, ok in zip(ap, await asyncio.gather(*(vede(x["nome"]) for x in ap))):
        x["vlan_ok"] = ok
    lette = dict(zip(config_ap, await asyncio.gather(*(_wireless_o_niente(n) for n in config_ap))))
    for x in ap:
        radio, sezioni = lette[x["nome"]]
        x["radio"] = [{"nome": k, "banda": v.get("band") or ""} for k, v in sorted(radio.items())]
        x["bande"] = reti.stato_radio(sezioni, config_ap[x["nome"]], tutti, x["reti"])
    # reti configurate sugli AP e non gestite qui
    gestite = {x["ssid"] for x in (*fisse, *nostre)}
    altre: dict[str, dict] = {}
    for x in ap:
        for ssid, radio in x["bande"].items():
            if ssid not in gestite:
                altre.setdefault(ssid, {})[x["nome"]] = any(v["acceso"] for v in radio.values())
    for r, t in zip(nostre, modelli):  # radio su cui il template crea la rete
        r["radio"] = sorted({v["device"] for v in reti.sezioni_template(t).values() if v["disabled"] != "1"})
    quadro = await _con_rete([{"nome": x["nome"], "id": x["id"], "sezioni": lette[x["nome"]][1], "config": config_ap[x["nome"]],
                               "assegnati": x["reti"], "bande": x["bande"]} for x in ap if x["config"]])
    scelte = ctx["reg"].roaming()

    def roaming(ssid: str, dal_template: bool = False) -> dict:
        """La scelta per la rete e a che punto è. Senza una scelta vale quello che c'è già sugli AP."""
        p = _senza_segreti(reti.piano_roaming(ssid, quadro, modelli))
        return {"scelto": scelte.get(ssid, dal_template or bool(p and p["attivo"])), "piano": p}

    for r in nostre:
        r["roaming"] = roaming(r["ssid"], r["roaming"])
    for f, nome in zip(fisse, (GRUPPO_WIFI, TEMPLATE_OSPITI)):
        cfg = next((t.get("config") for t in tutti if t.get("name") == nome), None) or {}
        f["roaming"] = {"scelto": any((i.get("wireless") or {}).get("ieee80211r") for i in cfg.get("interfaces", [])), "piano": None}
    return {"reti": nostre, "ap": ap, "fisse": fisse, "note": ctx["reg"].note_vlan(),
            "altre": [{"ssid": s, "ap": v, "roaming": roaming(s)} for s, v in sorted(altre.items())]}


def _senza_segreti(piano: dict | None) -> dict | None:
    return piano and {k: piano[k] for k in ("attivo", "possibile", "ap", "esclusi")}


async def _con_rete(ap: list[dict]) -> list[dict]:
    """Aggiunge a ogni AP la configurazione "network": serve solo se una sua rete non sta sulla LAN."""
    async def leggi(a: dict) -> dict:
        if all(x.get("network") in ("lan", ["lan"]) for x in a["sezioni"].values() if x.get("ssid")):
            return {}
        try:
            return (await _ubus(ctx["aps"][a["nome"]].call, "uci", "get", {"config": "network"})).get("values") or {}
        except (ErroreAzione, KeyError) as e:
            log.warning("%s: rete dell'AP non letta: %s", a["nome"], e)
            return {}
    return [{**a, "rete": n} for a, n in zip(ap, await asyncio.gather(*(leggi(a) for a in ap)))]


async def _roaming(ow, ssid: str, acceso: bool) -> list[str]:
    """Applica agli AP la scelta di 802.11r per una rete. Accenderlo ha effetto solo se la trasmettono almeno due AP
    con la stessa password, sicurezza e VLAN. Restituisce gli AP interessati."""
    registrati = [(n, d) for n, d in _ap_openwisp() if d.get("config")]
    tutti, modelli = await ow._tutti("controller/template/"), await reti.elenco(ow)
    lette = await asyncio.gather(*(_wireless_o_niente(n) for n, _ in registrati))
    quadro = []
    for (n, d), (_, sezioni) in zip(registrati, lette):
        conf, assegnati = await reti.templates_di(ow, d["id"])
        quadro.append({"nome": n, "id": d["id"], "sezioni": sezioni, "config": conf, "assegnati": assegnati,
                       "bande": reti.stato_radio(sezioni, conf, tutti, assegnati)})
    if not acceso:
        return await reti.spegni_roaming(ow, ssid, quadro, modelli)
    piano = reti.piano_roaming(ssid, await _con_rete(quadro), modelli)
    if not piano or not piano["possibile"]:
        return []
    if not piano["attivo"]:
        await reti.accendi_roaming(ow, piano)
    return piano["ap"]


async def _roaming_dopo(ow, ssid: str, dettagli: dict) -> None:
    """Una rete appena accesa su un AP: se per quella rete 802.11r è stato scelto, vale anche lì."""
    try:
        scelto = ctx["reg"].roaming().get(ssid)
        if scelto is None:   # rete rinominata o creata prima della scelta: vale il suo template
            scelto = any(r["ssid"] == ssid and r["roaming"] for r in map(reti.leggi, await reti.elenco(ow)))
        if not scelto:
            return
        if nomi := await _roaming(ow, ssid, True):
            dettagli["802.11r"] = nomi
    except Exception as e:
        log.warning("802.11r su %s: %s", ssid, e)
        raise ErroreAzione(f"La rete è accesa, ma 802.11r non si è attivato: {e}") from e


@app.post("/api/reti/roaming")
async def api_reti_roaming(request: Request):
    u = scrittura(request)
    dati = await request.json()
    ssid, acceso = str(dati.get("ssid", "")), bool(dati.get("acceso"))
    ow = _ow()
    if not ssid:
        raise HTTPException(400, "Rete non valida")
    dettagli = {"ssid": ssid}

    async def fn():
        contesto = (await ow.gruppo(GRUPPO_WIFI)).get("context") or {}
        fissa = {contesto.get(K_ospiti_ssid): TEMPLATE_OSPITI, contesto.get(K_ssid): GRUPPO_WIFI}.get(ssid)
        if fissa:   # rete di casa e ospiti: lo stesso template su tutti gli AP
            t = await ow.template(fissa)
            nuova = reti.con_roaming(t["config"], acceso, reti.dominio(fissa, None))
            if nuova != t["config"]:
                await ow.imposta_config_template(t["id"], nuova)
        else:
            ctx["reg"].imposta_roaming(ssid, acceso)   # prima: la scelta vale anche se un AP adesso non risponde
            dettagli["ap"] = await _roaming(ow, ssid, acceso)
        stato["openwisp"] = await ow.dispositivi()
        return {}

    await esegui(request, u, "accendi 802.11r" if acceso else "spegni 802.11r", ssid, dettagli, fn)
    return {"ok": True}


@app.get("/api/reti/accessi")
async def api_reti_accessi(request: Request):
    """Password e QR delle reti accese oltre a quella di casa e agli ospiti, che hanno già il loro riquadro.
    Separato da /api/reti, che le password non le manda mai."""
    utente(request)
    ow = _ow()
    tutti = await ow._tutti("controller/template/")
    modelli = await reti.elenco(ow)
    g = await ow.gruppo(GRUPPO_WIFI)
    c = g.get("context") or {}
    escluse = {c.get(K_ssid)}
    if await ow.template_id(config.ow_template_ospiti()) in (g.get("templates") or []):
        escluse.add(c.get(K_ospiti_ssid))
    registrati = dict(_ap_openwisp())
    nomi = list(dict.fromkeys([*registrati, *ctx.get("aps", {})]))
    lette = await asyncio.gather(*(_wireless_o_niente(n) for n in nomi))
    ap = []
    for n, (_, sezioni) in zip(nomi, lette):
        d = registrati.get(n)
        in_ow = bool(d and d.get("config"))
        conf, assegnati = await reti.templates_di(ow, d["id"]) if in_ow else ({}, [])
        ap.append({"nome": n, "sezioni": sezioni, "assegnati": assegnati,
                   "bande": reti.stato_radio(sezioni, conf, tutti if in_ow else [], assegnati)})
    voci = reti.accessi(ap, modelli, escluse)
    for v in voci:
        leggibile = v["chiave"] or v["tipo"] == "aperta"
        v["qr"] = qr_svg(qr_wifi(v["ssid"], v["chiave"], v["nascosta"])) if leggibile else None
    return {"reti": voci, "non_letti": [n for n, (radio, _) in zip(nomi, lette) if not radio]}


async def _wireless(nome: str) -> tuple[dict, dict]:
    """(radio, reti) dalla configurazione dell'AP, con una sola lettura."""
    v = (await _ubus(ctx["aps"][nome].call, "uci", "get", {"config": "wireless"})).get("values") or {}
    radio = {k: x for k, x in v.items() if x.get(".type") == "wifi-device"}
    return radio, {k: x for k, x in v.items() if k not in radio}


async def _wireless_o_niente(nome: str) -> tuple[dict, dict]:
    if nome not in ctx.get("aps", {}):
        return {}, {}
    try:
        return await _wireless(nome)
    except Exception as e:  # AP spento: niente caselle
        log.warning("%s: Wi‑Fi dell'AP non letto: %s", nome, e)
        return {}, {}


async def _sezioni_wifi(nome: str) -> dict:
    return (await _wireless(nome))[1]


async def _reti_proprie(nome: str, config_ap: dict) -> dict:
    if nome not in ctx.get("aps", {}):
        return {}
    try:
        return reti.locali(await _sezioni_wifi(nome), config_ap)
    except Exception as e:  # AP spento: le sue reti non si elencano
        log.warning("%s: reti dell'AP non lette: %s", nome, e)
        return {}


@app.post("/api/reti/banda")
async def api_reti_banda(request: Request):
    """Accende o spegne una rete su UNA radio di un AP. L'ultima radio spenta toglie dall'AP la rete di owlnest."""
    u = scrittura(request)
    dati = await request.json()
    ssid, radio, acceso = str(dati.get("ssid", "")), str(dati.get("radio", "")), bool(dati.get("acceso"))
    ow = _ow()
    nome, d = next(((n, d) for n, d in _ap_openwisp() if d["id"] == dati.get("ap")), (None, None))
    if not nome or nome not in ctx["aps"]:
        raise HTTPException(404, "access point sconosciuto")

    dettagli = {"ssid": ssid, "radio": radio}

    async def fn():
        radios, sezioni = await _wireless(nome)
        if radio not in radios:
            raise ErroreAzione("Questo access point non ha quella radio")
        nostra = next((t for t in await reti.elenco(ow) if reti.leggi(t)["ssid"] == ssid), None)
        _, assegnati = await reti.templates_di(ow, d["id"])
        create = reti.sezioni_template(nostra) if nostra else {}
        proprie = {n: x for n, x in sezioni.items() if x.get("ssid") == ssid and x.get("mode", "ap") == "ap" and n not in create}

        if nostra and (nostra["id"] in assegnati or not proprie):
            mie = [n for n, x in create.items() if x["device"] == radio]
            attive = {n for n, x in create.items() if x["disabled"] != "1"}
            if not mie:
                raise ErroreAzione("Su questa radio owlnest non crea la rete")
            if not attive.issuperset(mie):
                raise ErroreAzione("Banda esclusa per questa rete: cambiala in Modifica")
            if nostra["id"] not in assegnati:
                if not acceso:
                    return {}
                await _controlla_radio(nome)
                if not await _ubus(ctx["aps"][nome].vede_vlan, rete_lan()):
                    raise ErroreAzione("Questo access point non è raggiungibile dalla VLAN: non fa da ponte sulla LAN del router")
                await reti.scrivi_ap(ow, d["id"], {n: None if n in mie else "1" for n in attive}, assegnati + [nostra["id"]])
            else:
                c, _ = await reti.templates_di(ow, d["id"])
                ora = reti.stato_radio({}, c, [nostra], assegnati).get(ssid, {})
                accese = {n for n, x in create.items() if n in attive and ora.get(x["device"], {}).get("acceso")}
                accese = accese | set(mie) if acceso else accese - set(mie)
                if accese:
                    await reti.scrivi_ap(ow, d["id"], {n: None if n in accese else "1" for n in attive})
                else:  # nessuna banda: via il template e le sue scelte, in un colpo solo
                    await reti.scrivi_ap(ow, d["id"], {n: None for n in create}, [t for t in assegnati if t != nostra["id"]])
        else:  # rete di casa, ospiti o configurata sull'AP: si spegne la sezione, non si cancella
            mie = [n for n, x in proprie.items() if x.get("device") == radio]
            if not mie:
                raise ErroreAzione("Rete non trovata su questa radio")
            if any(n.startswith("cfg") for n in mie):
                raise ErroreAzione("Rete senza nome nella configurazione dell'access point: spegnila da LuCI")
            # per le sezioni dei template di owlnest riaccendere = togliere la scelta, così vale il template
            su = None if all(n.startswith(f"wifi_{config.ident()}") for n in mie) else "0"
            await reti.scrivi_ap(ow, d["id"], {n: su if acceso else "1" for n in mie})
        if acceso:
            await _roaming_dopo(ow, ssid, dettagli)
        stato["openwisp"] = await ow.dispositivi()
        return {}

    await esegui(request, u, "accendi rete sull'AP" if acceso else "spegni rete sull'AP", nome, dettagli, fn)
    return {"ok": True}


def _trasmette(nome: str, ssid: str) -> bool:
    return any(r.get("ssid") == ssid for r in (stato["ap"].get(nome) or {}).get("radio") or [])


@app.post("/api/reti/importa")
async def api_reti_importa(request: Request):
    u = scrittura(request)
    ssid = str((await request.json()).get("ssid", ""))
    ow = _ow()
    nomi = list(ctx["aps"])  # dalla configurazione: vale anche per una rete spenta
    lette = dict(zip(nomi, await asyncio.gather(*(_reti_proprie(n, {}) for n in nomi))))
    # se più AP hanno questa rete, comanda uno che la tiene accesa: altrove può esserci una vecchia copia
    nome = min((n for n in nomi if ssid in lette[n]), key=lambda n: not lette[n][ssid]["accesa"], default=None)
    if not nome:
        raise HTTPException(404, "Rete non trovata sugli access point")
    org = (await ow.gruppo(GRUPPO_WIFI))["organization"]

    async def fn():
        rete = (await _ubus(ctx["aps"][nome].call, "uci", "get", {"config": "network"})).get("values") or {}
        dati = reti.da_uci(await _sezioni_wifi(nome), ssid, rete)
        return {"id": await reti.salva(ow, dati, org, None, senza_vlan=not dati.get("vlan"))}

    await esegui(request, u, "importa rete Wi‑Fi", nome, {"ssid": ssid}, fn)
    return {"ok": True}


async def _salva_rete(request: Request, rid: str | None):
    u = scrittura(request)
    dati = await request.json()
    ow = _ow()
    g = await ow.gruppo(GRUPPO_WIFI)
    org = g["organization"]
    occupati = {(g.get("context") or {}).get(k) for k in (K_ssid, K_ospiti_ssid)}
    dettagli = {"ssid": dati.get("ssid"), "vlan": dati.get("vlan"), "password_cambiata": bool(dati.get("chiave"))}

    async def fn():
        if str(dati.get("ssid", "")).strip() in occupati:
            raise ErroreAzione("Questo nome è già usato dalla rete di casa o dagli ospiti")
        return {"id": await reti.salva(ow, dati, org, rid)}

    return await esegui(request, u, "rete Wi‑Fi su VLAN", str(dati.get("ssid")), dettagli, fn)


@app.post("/api/reti")
async def api_reti_crea(request: Request):
    return await _salva_rete(request, None)


@app.post("/api/reti/{rid}")
async def api_reti_modifica(rid: str, request: Request):
    return await _salva_rete(request, rid)


@app.post("/api/reti/{rid}/elimina")
async def api_reti_elimina(rid: str, request: Request):
    u = scrittura(request)
    ow = _ow()

    async def fn():
        await reti.elimina(ow, rid, [d["id"] for d in stato["openwisp"] if d.get("config")])
        return {}

    await esegui(request, u, "elimina rete Wi‑Fi", rid, {}, fn)
    return {"ok": True}


@app.post("/api/reti/{rid}/ap/{device_id}")
async def api_reti_assegna(rid: str, device_id: str, request: Request):
    u = scrittura(request)
    acceso = bool((await request.json()).get("acceso"))
    ow = _ow()
    nome = next((n for n, d in _ap_openwisp() if d["id"] == device_id), None)
    if not nome:
        raise HTTPException(404, "access point sconosciuto")
    rete = next((reti.leggi(t) for t in await reti.elenco(ow) if t["id"] == rid), None)
    if not rete:
        raise HTTPException(404, "Rete non trovata")

    if acceso:
        await _controlla_radio(nome)
        ap: UbusAP | None = ctx["aps"].get(nome)
        if ap and not await _ubus(ap.vede_vlan, rete_lan()):
            raise HTTPException(400, "Questo access point non è raggiungibile dalla VLAN: non fa da ponte sulla LAN del router")
        if _trasmette(nome, rete["ssid"]) and rid not in (await reti.templates_di(ow, device_id))[1]:
            raise HTTPException(400, "Questo access point trasmette già questa rete dalla sua configurazione")

    dettagli = {"ssid": rete["ssid"], "vlan": rete["vlan"]}

    async def fn():
        await reti.assegna(ow, device_id, rid, acceso)
        if acceso:
            await _roaming_dopo(ow, rete["ssid"], dettagli)
        stato["openwisp"] = await ow.dispositivi()
        return {}

    await esegui(request, u, "aggiungi rete all'AP" if acceso else "togli rete dall'AP", nome, dettagli, fn)
    return {"ok": True}


@app.post("/api/wifi/cliente/{mac}/{azione}")
async def api_wifi_cliente(mac: str, azione: str, request: Request):
    u = scrittura(request)
    mac = valida_mac(mac)
    c = trova_cliente(stato["ap"], mac)
    if not c:
        raise HTTPException(400, "Il dispositivo non è collegato a un access point gestito")
    ap: UbusAP = ctx["aps"][c["ap"]]
    disp = next((x for x in dispositivi_correnti() if x["mac"] == mac), None)
    nome = disp["nome"] if disp else mac
    if azione == "disconnetti":
        dettagli = {"nome": nome, "ap": c["ap"], "iface": c["iface"]}

        async def fn():
            await _ubus(ap.disconnetti, c["iface"], mac)
            return {}
        titolo = "disconnetti dal Wi‑Fi"
    elif azione == "sposta":
        dati = await request.json()
        dest_ap, dest_if = dati.get("ap"), dati.get("iface")
        radio = next((r for r in (stato["ap"].get(dest_ap) or {}).get("radio", []) if r["iface"] == dest_if), None)
        if not radio or dest_ap not in ctx["aps"]:
            raise HTTPException(400, "Destinazione sconosciuta")
        if (dest_ap, dest_if) == (c["ap"], c["iface"]):
            raise HTTPException(400, "Il dispositivo è già lì")
        dettagli = {"nome": nome, "da": f"{c['ap']} {c['band']}", "a": f"{dest_ap} {radio['banda']}"}

        async def fn():
            nr = await _ubus(ctx["aps"][dest_ap].vicino_proprio, dest_if)
            await _ubus(ap.sposta, c["iface"], mac, [nr])
            return {}
        titolo = "sposta su altro AP/banda"
    else:
        raise HTTPException(404, "azione sconosciuta")
    await esegui(request, u, titolo, mac, dettagli, fn)
    return {"ok": True}


@app.get("/api/wifi/ap/{nome}/scansione")
async def api_wifi_scansione(nome: str, request: Request):
    utente(request)
    ap: UbusAP | None = ctx["aps"].get(nome)
    a = stato["ap"].get(nome)
    if not ap or not a or not a.get("online"):
        raise HTTPException(400, "Access point sconosciuto o offline")
    propri = {r["bssid"] for x in stato["ap"].values() for r in x.get("radio", []) if r.get("bssid")}
    out = []
    for r in a["radio"]:
        reti = await _ubus(ap.scansione, r["iface"])
        out.append({"iface": r["iface"], "banda": r["banda"], "canale": r["canale"], **riassumi_scansione(reti, r["banda"] or "", propri)})
    return {"ap": nome, "radio": out}


async def _radio_di(nome: str) -> tuple[dict, str]:
    """Radio di un AP (con le larghezze possibili) e il suo id OpenWISP."""
    ap: UbusAP | None = ctx["aps"].get(nome)
    d = dict(_ap_openwisp()).get(nome)
    if not ap or not d or not d.get("config"):
        raise HTTPException(404, "Questo access point non ha una configurazione in OpenWISP")
    radio = await _ubus(ap.radio_dettagli)
    for r in radio.values():
        r["larghezze"] = larghezze(r["attuale"]["htmode"], r["banda"], r["htmodes"])
    return radio, d["id"]


@app.get("/api/wifi/ap/{nome}/radio")
async def api_radio(nome: str, request: Request):
    utente(request)
    radio, did = await _radio_di(nome)
    scelte = await reti.radio_scelte(_ow(), did)
    for k, r in radio.items():
        r["scelta"] = {c: (scelte.get(k) or {}).get(c, "") for c in CAMPI_RADIO}
    return {"radio": radio}


@app.post("/api/wifi/ap/{nome}/radio")
async def api_radio_imposta(nome: str, request: Request):
    u = scrittura(request)
    richiesta = (await request.json()).get("radio") or {}
    radio, did = await _radio_di(nome)
    voci = valida_radio(richiesta, radio)
    ow = _ow()

    async def fn():
        await reti.imposta_radio(ow, did, voci)
        stato["openwisp"] = await ow.dispositivi()
        return {}

    await esegui(request, u, "canale e potenza", nome,
                 {v["config_value"]: {c: v[c] for c in CAMPI_RADIO if c in v} for v in voci}, fn)
    return {"ok": True}


@app.post("/api/wifi/ap/{nome}/riavvia")
async def api_wifi_riavvia(nome: str, request: Request):
    u = scrittura(request)
    ap: UbusAP | None = ctx["aps"].get(nome)
    if not ap:
        raise HTTPException(400, "Access point sconosciuto")

    async def fn():
        await _ubus(ap.riavvia)
        return {}

    await esegui(request, u, "riavvia access point", nome, {}, fn)
    return {"ok": True}


# --- fase 5b: certificati (Trust di OPNsense + TLS dei servizi di casa) ---------
def _ca_casa() -> str:
    return config.ca_casa()


def punti_tls() -> list[dict]:
    """I servizi HTTPS della casa da controllare: owlnest, OPNsense, OpenWISP e gli AP già su https."""
    e = os.environ
    host, porta, sni = config.sonda_se_stesso()
    opn = httpx.URL(e["OPNSENSE_URL"])
    punti = [{"nome": f"{config.ident()} (pannello)", "host": host, "porta": porta, "sni": sni},
             {"nome": "OPNsense (GUI)", "host": opn.host, "porta": opn.port or 443, "sni": opn.host}]
    if e.get("OPENWISP_URL"):
        api = httpx.URL(e["OPENWISP_URL"])
        punti.append({"nome": "OpenWISP (API)", "host": api.host, "porta": api.port or 443, "sni": api.host})
        dash = httpx.URL(config.openwisp_agent_url())
        if dash.host != api.host:
            punti.append({"nome": "OpenWISP (dashboard)", "host": dash.host, "porta": dash.port or 443, "sni": dash.host})
    for nome, ap in sorted(ctx["aps"].items()):
        u = httpx.URL(ap.url)
        if u.scheme == "https":
            punti.append({"nome": f"AP {nome}", "host": u.host, "porta": u.port or 443, "sni": u.host})
    return punti


async def tutti_i_certificati() -> list[dict]:
    t: cert.Trust = ctx["trust"]
    trust = await t.elenco()
    return trust["ca"] + trust["certificati"] + await cert.sonde(punti_tls(), _ca_casa())


@app.get("/api/certificati")
async def api_certificati(request: Request):
    utente(request)
    t: cert.Trust = ctx["trust"]
    try:
        trust = await t.elenco()
    except httpx.HTTPStatusError as e:
        raise ErroreAzione(f"OPNsense non mostra il Trust a owlnest ({e.response.status_code}): "
                           "servono i permessi page-system-camanager e page-system-certmanager") from e
    pem = Path(_ca_casa()).read_text()
    servizi = await cert.sonde(punti_tls(), _ca_casa())
    ca = cert.info_pem(_ca_casa())
    imp = cert.impronta(pem)
    stato["certificati"] = [{"nome": c["nome"], "giorni": c["giorni"], "stato": c["stato"]}
                            for c in trust["ca"] + trust["certificati"] + servizi if c["stato"] in ("presto", "scaduto")]
    return {"ca_casa": {**ca, "impronta": imp, "in_opnsense": trust["impronte_ca"].get(imp)},
            "opnsense": {"ca": trust["ca"], "certificati": trust["certificati"]},
            "servizi": servizi, "avviso_giorni": cert.GIORNI_AVVISO}


@app.get("/api/certificati/ca-casa.crt")
async def api_ca_casa_file(request: Request):
    utente(request)
    return Response(Path(_ca_casa()).read_text(), media_type="application/x-x509-ca-cert",
                    headers={"Content-Disposition": 'attachment; filename="ca-casa.crt"'})


@app.post("/api/certificati/ca-casa/importa")
async def api_ca_casa_importa(request: Request):
    u = scrittura(request)
    t: cert.Trust = ctx["trust"]
    pem = Path(_ca_casa()).read_text()
    r = await esegui(request, u, "importa CA di casa in OPNsense", "Trust", {"impronta": cert.impronta(pem)[:16]},
                     lambda: t.importa_ca(pem))
    return {"ok": True, **(r or {})}


@app.post("/api/certificati/ca/{uuid}/elimina")
async def api_ca_elimina(uuid: str, request: Request):
    u = scrittura(request)
    t: cert.Trust = ctx["trust"]
    await esegui(request, u, "togli CA da OPNsense", uuid, {}, lambda: t.elimina_ca(uuid))
    return {"ok": True}


# --- fase 5: firmware degli AP (owut) ------------------------------------------
@app.get("/api/ap/{nome}/firmware")
async def api_ap_firmware(nome: str, request: Request):
    utente(request)
    ap: UbusAP | None = ctx["aps"].get(nome)
    if not ap:
        raise HTTPException(400, "Access point sconosciuto")
    try:
        r = fw.riassumi(await _ubus(ap.firmware, "stato"))
    except ErroreAzione as e:  # AP senza firmware.sh o senza ACL (es. lab-isp): niente aggiornamenti da qui
        return {"ap": nome, "disponibile": False, "motivo": str(e)}
    return {"ap": nome, "disponibile": True, **r, "da_aggiornare": fw.da_aggiornare(r)}


@app.post("/api/ap/{nome}/firmware/{azione}")
async def api_ap_firmware_azione(nome: str, azione: str, request: Request):
    u = scrittura(request)
    if azione not in fw.AZIONI:
        raise HTTPException(404)
    ap: UbusAP | None = ctx["aps"].get(nome)
    if not ap:
        raise HTTPException(400, "Access point sconosciuto")
    if azione == "aggiorna":  # installa un'immagine nuova e riavvia l'AP: chiede il codice 2FA
        conferma_codice(request, await request.json())

    async def fn():
        esito = (await _ubus(ap.firmware, azione)).strip()
        if esito == "occupato":
            raise ErroreAzione("Su questo access point c'è già un controllo o un aggiornamento in corso")
        return {}

    nomi = {"controlla": "controlla aggiornamenti AP", "aggiorna": "aggiorna firmware AP"}
    await esegui(request, u, nomi[azione], nome, {}, fn)
    return {"ok": True}


# --- fase 4: profili di accesso (orari, AdGuard) -------------------------------
_servizi_cache: dict = {}


async def servizi_adguard() -> list[dict]:
    if not ctx.get("adguard"):
        raise HTTPException(400, "AdGuard non configurato")
    if not _servizi_cache or time.time() - _servizi_cache["t"] > 3600:
        _servizi_cache.update(t=time.time(), lista=await ctx["adguard"].servizi())
    return _servizi_cache["lista"]


@app.get("/api/adguard/servizi")
async def api_servizi(request: Request):
    utente(request)
    return {"servizi": await servizi_adguard()}


async def _regole_dal_corpo(dati: dict) -> tuple[bool, list[str], list[dict]]:
    orari = valida_orari(dati.get("orari") or [])
    protezione = bool(dati.get("protezione"))
    servizi = dati.get("servizi") or []
    if servizi or protezione:
        servizi = valida_servizi(servizi, {s["id"] for s in await servizi_adguard()})
    return protezione, servizi, orari


async def _applica_regole(annulla) -> dict:
    """Porta blocchi e AdGuard alle regole appena salvate; se fallisce, il database torna com'era."""
    try:
        r = await allinea_blocchi()
        await allinea_adguard()
    except Exception:
        annulla()  # il database deve dire la verità
        raise
    return {"esito": "ok", **(r or {})}


def _e_il_router(mac: str) -> bool:
    disp = next((x for x in dispositivi_correnti() if x["mac"] == mac), None)
    return bool(disp) and disp["ip"] == rete_lan().split("/")[0]


@app.get("/api/dispositivo/{mac}/profilo")
async def api_profilo(mac: str, request: Request):
    utente(request)
    mac = valida_mac(mac)
    reg: Registro = ctx["reg"]
    p = reg.profili().get(mac) or {"protezione": False, "servizi": [], "orari": [], "modello": None}
    return {**p, "in_pausa": mac in (ctx.get("pausa") or set()),
            "modelli": [{"id": i, "nome": m["nome"]} for i, m in reg.modelli().items()]}


@app.post("/api/dispositivo/{mac}/profilo")
async def api_profilo_salva(mac: str, request: Request):
    u = scrittura(request)
    mac = valida_mac(mac)
    dati = await request.json()
    reg: Registro = ctx["reg"]
    modello = None
    if dati.get("modello"):
        modello = next((i for i in reg.modelli() if str(i) == str(dati["modello"])), None)
        if modello is None:
            raise HTTPException(404, "Profilo non trovato")
        m = reg.modelli()[modello]
        protezione, servizi, orari = m["protezione"], m["servizi"], m["orari"]
    else:
        protezione, servizi, orari = await _regole_dal_corpo(dati)
    disp = next((x for x in dispositivi_correnti() if x["mac"] == mac), None)
    nome = disp["nome"] if disp else mac
    if orari and _e_il_router(mac):
        raise HTTPException(400, "Il router non può avere orari senza Internet")
    prima = reg.profili().get(mac)

    def annulla():
        if prima:
            reg.salva_profilo(mac, prima["nome"], prima["protezione"], prima["servizi"], prima["orari"], prima["modello"])
        else:
            reg.salva_profilo(mac, nome, False, [], [])

    async def fn():
        reg.salva_profilo(mac, nome, protezione, servizi, orari, modello)
        return await _applica_regole(annulla)

    await esegui(request, u, "profilo di accesso", mac,
                 {"nome": nome, "profilo": reg.modelli()[modello]["nome"] if modello else None, "protezione": protezione,
                  "servizi": servizi, "orari": descrivi_orari(orari)}, fn)
    return {"ok": True, "in_pausa": mac in (ctx.get("pausa") or set())}


@app.get("/api/profili")
async def api_profili(request: Request):
    utente(request)
    reg: Registro = ctx["reg"]
    assegnati = reg.profili()
    return {"profili": [{"id": i, **m, "orari_testo": descrivi_orari(m["orari"]),
                         "dispositivi": sorted(p["nome"] or mac for mac, p in assegnati.items() if p["modello"] == i)}
                        for i, m in reg.modelli().items()]}


@app.post("/api/profili")
async def api_profili_salva(request: Request):
    u = scrittura(request)
    dati = await request.json()
    reg: Registro = ctx["reg"]
    nome = valida_nome_libero(dati.get("nome", ""))
    mid = int(dati["id"]) if str(dati.get("id") or "").isdigit() else None
    prima = reg.modelli().get(mid)
    if mid is not None and not prima:
        raise HTTPException(404, "Profilo non trovato")
    if any(m["nome"].lower() == nome.lower() and i != mid for i, m in reg.modelli().items()):
        raise HTTPException(400, "C'è già un profilo con questo nome")
    protezione, servizi, orari = await _regole_dal_corpo(dati)
    if orari and any(p["modello"] == mid and _e_il_router(mac) for mac, p in reg.profili().items() if mid is not None):
        raise HTTPException(400, "Il router non può avere orari senza Internet")

    async def fn():
        nuovo = reg.salva_modello(mid, nome, protezione, servizi, orari)

        def annulla():
            if prima:
                reg.salva_modello(mid, prima["nome"], prima["protezione"], prima["servizi"], prima["orari"])
            else:
                reg.elimina_modello(nuovo)

        return await _applica_regole(annulla)

    await esegui(request, u, "salva profilo", nome,
                 {"protezione": protezione, "servizi": servizi, "orari": descrivi_orari(orari)}, fn)
    return {"ok": True}


@app.post("/api/profili/{mid}/elimina")
async def api_profili_elimina(mid: int, request: Request):
    u = scrittura(request)
    reg: Registro = ctx["reg"]
    m = reg.modelli().get(mid)
    if not m:
        raise HTTPException(404, "Profilo non trovato")
    if any(p["modello"] == mid for p in reg.profili().values()):
        raise HTTPException(400, "Prima togli il profilo dai dispositivi che lo usano")

    async def fn():
        reg.elimina_modello(mid)
        return {}

    await esegui(request, u, "elimina profilo", m["nome"], {}, fn)
    return {"ok": True}


# --- fase 4: rete ospiti --------------------------------------------------------
TEMPLATE_OSPITI = config.ow_template_ospiti()


@app.get("/api/ospiti")
async def api_ospiti(request: Request):
    utente(request)
    ow = _ow()
    g = await ow.gruppo(GRUPPO_WIFI)
    t = await ow.template(TEMPLATE_OSPITI)
    c = g.get("context") or {}
    ssid, chiave = c.get(K_ospiti_ssid, ""), c.get(K_ospiti_key, "")
    o = leggi_opzioni(t.get("config") or {})
    return {"attiva": t["id"] in (g.get("templates") or []), "ssid": ssid, "chiave": chiave, **o,
            "qr": qr_svg(qr_wifi(ssid, chiave, o["nascosta"])) if ssid and chiave else None}


@app.post("/api/ospiti")
async def api_ospiti_imposta(request: Request):
    u = scrittura(request)
    dati = await request.json()
    ow = _ow()
    g = await ow.gruppo(GRUPPO_WIFI)
    t = await ow.template(TEMPLATE_OSPITI)
    tid = t["id"]
    vecchio = g.get("context") or {}
    ssid = valida_ssid(dati.get("ssid") or vecchio.get(K_ospiti_ssid, ""))
    chiave = valida_chiave(dati["chiave"]) if dati.get("chiave") else vecchio.get(K_ospiti_key, "")
    if ssid == vecchio.get(K_ssid):
        raise HTTPException(400, "La rete ospiti deve avere un nome diverso da quella principale")
    attiva = bool(dati.get("attiva"))
    templates = [t for t in (g.get("templates") or []) if t != tid] + ([tid] if attiva else [])
    prima = leggi_opzioni(t.get("config") or {})
    o = valida_opzioni(dati, prima)
    dettagli = {"attiva": attiva, "ssid": ssid, **o, "password_cambiata": chiave != vecchio.get(K_ospiti_key)}

    async def fn():
        if o != prima:  # prima del gruppo: la rete si accende già con le opzioni giuste
            await ow.imposta_config_template(tid, applica_opzioni(t["config"], o))
        await ow.imposta_contesto(g, {**vecchio, K_ospiti_ssid: ssid, K_ospiti_key: chiave}, templates)
        stato["openwisp"] = await ow.dispositivi()
        return {}

    await esegui(request, u, "rete ospiti " + ("accesa" if attiva else "spenta"), GRUPPO_WIFI, dettagli, fn)
    return {"ok": True}


# --- fase 4: aggiungere un access point -----------------------------------------
TOKEN_AP_MIN = 30
token_ap: dict[str, dict] = {}


@app.post("/api/ap/nuovo")
async def api_ap_nuovo(request: Request):
    u = scrittura(request)
    e = os.environ
    if not e.get("OPENWISP_SHARED_SECRET"):
        raise HTTPException(400, "Manca OPENWISP_SHARED_SECRET nel .env di owlnest")
    for t, v in list(token_ap.items()):
        if v["scade"] < time.time():
            token_ap.pop(t)
    t = secrets.token_urlsafe(18)
    hub = config.url_per_ap()
    password = password_ap.nuova()   # ogni AP ha la sua: si salva quando l'AP si registra
    script = script_installa_ap(url_hub=hub, token=t, acl_json=config.adatta((BASE / "owlnest.acl.json").read_text()),
                                hub_user=e["UBUS_HUB_USER"], hub_password=password,
                                openwisp_url=config.openwisp_agent_url(), rebind=config.openwisp_dominio_rebind(),
                                shared_secret=e["OPENWISP_SHARED_SECRET"],
                                ca_pem=Path(config.ca_casa()).read_text(),
                                firmware_sh=(BASE / "ap-firmware.sh").read_text())
    sha = hashlib.sha256(script.encode()).hexdigest()
    token_ap[t] = {"scade": time.time() + TOKEN_AP_MIN * 60, "script": script, "utente": u, "password": password}
    comando = (f"wget -q -O /tmp/owlnest-ap.sh --no-check-certificate {hub}/ap/installa/{t} && "
               f"echo '{sha}  /tmp/owlnest-ap.sh' | sha256sum -c -s && sh /tmp/owlnest-ap.sh; rm -f /tmp/owlnest-ap.sh")
    ctx["reg"].annota(utente=u, ip=ip_client(request), azione="nuovo AP: comando creato", oggetto="-",
                      dettagli={"valido_minuti": TOKEN_AP_MIN}, esito="ok")
    return {"comando": comando, "valido_minuti": TOKEN_AP_MIN}


def _token_valido(t: str) -> dict:
    v = token_ap.get(t)
    if not v or v["scade"] < time.time():
        raise HTTPException(404, "comando scaduto o già usato: creane uno nuovo dal pannello")
    return v


@app.get("/ap/installa/{t}")
async def ap_installa(t: str):
    v = _token_valido(t)
    return Response(v["script"], media_type="text/plain", headers={"Cache-Control": "no-store"})


@app.post("/ap/registrato/{t}")
async def ap_registrato(t: str, request: Request):
    v = _token_valido(t)
    form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
    nome = re.sub(r"[^A-Za-z0-9-]", "-", form.get("nome", ""))[:40].strip("-") or "ap"
    try:
        ip = valida_ip_lan(form.get("ip", ""), rete_lan())
    except ErroreAzione as e:
        raise HTTPException(400, str(e)) from e
    if ip != ip_client(request) and ip_client(request) not in ("127.0.0.1", "?"):
        raise HTTPException(400, "L'IP dichiarato non corrisponde a chi chiama")
    url = f"http://{ip}/ubus"
    gia = next((a.nome for a in ctx["aps"].values() if httpx.URL(a.url).host == ip), None)  # anche se già passato a https
    if gia:   # script rilanciato su un AP che c'era gia': adesso ha la password nuova
        password_ap.salva(gia, v["password"])
        a = ctx["aps"][gia]
        a.riserva, a.password, a.sid = a.password, v["password"], None
        token_ap.pop(t, None)
        return Response(f"già presente come {gia}\n", media_type="text/plain")
    if nome in ctx["aps"]:
        nome = f"{nome}-{ip.split('.')[-1]}"
    password_ap.salva(nome, v["password"])
    ctx["reg"].aggiungi_ap(nome, url)
    avvia_ap(nome, url)
    token_ap.pop(t, None)
    ctx["reg"].annota(utente=v["utente"], ip=ip, azione="nuovo AP registrato", oggetto=nome, dettagli={"url": url}, esito="ok")
    return Response(f"registrato come {nome}\n", media_type="text/plain")


async def _controlla_radio(nome: str) -> None:
    ap: UbusAP | None = ctx["aps"].get(nome)
    radio = await _ubus(ap.radio_fisiche) if ap else {}
    if radio.get("radio0") != "2g" or radio.get("radio1") != "5g":
        raise HTTPException(400, f"Il template Wi‑Fi vuole radio0 = 2,4 GHz e radio1 = 5 GHz; questo AP ha {radio or 'nessuna radio'}")


def valida_etichetta(v: str, nome: str, ap: list[str], usate: dict[str, str]) -> str:
    """Nome mostrato per un AP: vuoto = torna al nome interno; niente doppioni."""
    v = (v or "").strip()
    if len(v) > 32 or not v.isprintable():
        raise HTTPException(400, "Nome dell'access point: al massimo 32 caratteri")
    altri = {usate.get(n, n).casefold() for n in ap if n != nome}
    if v.casefold() in altri:
        raise HTTPException(400, "C'è già un access point con questo nome")
    return "" if v == nome else v


@app.post("/api/ap/{nome}/rinomina")
async def api_ap_rinomina(nome: str, request: Request):
    u = scrittura(request)
    if nome not in ctx["aps"]:
        raise HTTPException(404, "access point sconosciuto")
    reg: Registro = ctx["reg"]
    etichetta = valida_etichetta(str((await request.json()).get("etichetta", "")), nome, list(ctx["aps"]), reg.nomi_ap())

    async def fn():
        reg.rinomina_ap(nome, etichetta)
        return {}

    await esegui(request, u, "rinomina AP", nome, {"etichetta": etichetta}, fn)
    return {"ok": True}


@app.post("/api/ap/{nome}/gruppo")
async def api_ap_gruppo(nome: str, request: Request):
    u = scrittura(request)
    dentro = bool((await request.json()).get("wifi"))
    ow = _ow()
    a = stato["ap"].get(nome) or {}
    d = next((x for x in stato["openwisp"] if _stesso_ap(x, nome, a)), None)
    if not d:
        raise HTTPException(400, "Questo access point non è (ancora) registrato in OpenWISP")
    g = await ow.gruppo(GRUPPO_WIFI)
    if dentro:
        await _controlla_radio(nome)

    async def fn():
        await ow.imposta_gruppo_dispositivo(d["id"], g["id"] if dentro else None)
        stato["openwisp"] = await ow.dispositivi()
        return {}

    await esegui(request, u, "AP nel Wi‑Fi di casa" if dentro else "AP fuori dal Wi‑Fi di casa", nome, {}, fn)
    return {"ok": True}


@app.get("/")
async def index():
    # the default language (OWLNEST_LANG) goes in the page; each browser can switch and remember it
    lingua = os.environ.get("OWLNEST_LANG", "en") if os.environ.get("OWLNEST_LANG", "en") in ("en", "it") else "en"
    html = (BASE / "static" / "index.html").read_text().replace('<html lang="it">', f'<html lang="it" data-lingua="{lingua}">', 1)
    return Response(html, media_type="text/html", headers={"Cache-Control": "no-cache"})


class Statici(StaticFiles):
    async def get_response(self, path, scope):
        r = await super().get_response(path, scope)
        r.headers["Cache-Control"] = "no-cache"  # il browser ricontrolla (ETag): dopo un aggiornamento niente JS vecchio
        return r


app.mount("/static", Statici(directory=BASE / "static"), name="static")
