"""Fase 5b: certificati. Trust di OPNsense (CA e certificati) + i certificati TLS che la casa usa davvero.

Regola: le chiavi private non escono mai da qui. L'API di OPNsense restituisce anche `prv_payload`
nelle ricerche: `riga_trust` tiene solo i campi pubblici, e nulla del resto arriva al browser.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import socket
import ssl
import tempfile
import time

from . import config
from .azioni import ErroreAzione, Scrittura

PREFISSO = f"{config.ident()}: "
DESCR_CA_CASA = PREFISSO + "local CA"
GIORNI_AVVISO = 30
DURATA_AUTOMATICA = 7 * 86400
_CAMPI_PUBBLICI = ("uuid", "refid", "descr", "commonname", "caref", "valid_from", "valid_to", "in_use",
                   "cert_type", "key_type", "digest", "altnames_dns", "altnames_ip")


def _lista(v) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v if x]
    return [x.strip() for x in str(v or "").replace("\n", ",").split(",") if x.strip()]


def stato_scadenza(scade: int | None, adesso: float | None = None) -> dict:
    """{"giorni": n, "stato": ok | presto | scaduto | ?} per una scadenza in secondi epoch."""
    if not scade:
        return {"giorni": None, "stato": "?"}
    giorni = int((scade - (adesso if adesso is not None else time.time())) // 86400)
    return {"giorni": giorni, "stato": "scaduto" if giorni < 0 else "presto" if giorni < GIORNI_AVVISO else "ok"}


def riga_trust(r: dict, tipo: str, nomi_ca: dict[str, str], adesso: float | None = None) -> dict:
    """Una CA o un certificato del Trust di OPNsense, solo campi pubblici."""
    pub = {k: r.get(k) for k in _CAMPI_PUBBLICI}
    try:
        scade = int(pub.get("valid_to") or 0) or None
    except ValueError:
        scade = None
    caref = pub.get("caref") or ""
    return {
        "fonte": "opnsense", "tipo": tipo, "uuid": pub["uuid"], "refid": pub.get("refid"),
        "nome": pub.get("descr") or pub.get("commonname") or "—", "cn": pub.get("commonname"),
        "nomi": _lista(pub.get("altnames_dns")) + _lista(pub.get("altnames_ip")),
        "emittente": nomi_ca.get(caref, "CA sconosciuta") if caref else "se stesso",
        "in_uso": str(pub.get("in_use")) == "1", "scade": scade,
        "modificabile": (pub.get("descr") or "").startswith(PREFISSO),
        **stato_scadenza(scade, adesso),
    }


def impronta(pem: str) -> str:
    """SHA-256 del DER, come lo mostrano browser e openssl."""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.strip() + "\n")).hexdigest()


def _decodifica_der(der: bytes) -> dict:
    # La libreria standard decodifica solo da file (funzione interna di CPython, stabile da anni).
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(ssl.DER_cert_to_PEM_cert(der))
    try:
        return ssl._ssl._test_decode_cert(f.name)  # type: ignore[attr-defined]
    finally:
        os.unlink(f.name)


def info_pem(percorso: str) -> dict:
    """Nome, emittente e scadenza di un certificato PEM su disco (la CA di casa)."""
    c = ssl._ssl._test_decode_cert(percorso)  # type: ignore[attr-defined]
    scade = int(ssl.cert_time_to_seconds(c["notAfter"])) if c.get("notAfter") else None
    return {"cn": _nome(c.get("subject")), "emittente": _nome(c.get("issuer")), "scade": scade, **stato_scadenza(scade)}


def _nome(rdn) -> str:
    for parte in rdn or ():
        for k, v in parte:
            if k == "commonName":
                return v
    return "—"


def sonda_tls(host: str, porta: int, sni: str | None, ca: str, timeout: float = 5) -> dict:
    """Si collega, legge il certificato presentato e dice se la CA di casa lo garantisce."""
    out: dict = {"verificato": False, "errore": None}
    ctx = ssl.create_default_context(cafile=ca)
    ctx.check_hostname = bool(sni)
    try:
        with socket.create_connection((host, porta), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=sni or host) as t:
            der = t.getpeercert(binary_form=True)
            out["verificato"] = True
    except ssl.SSLCertVerificationError as e:
        out["errore"] = e.verify_message or str(e)
        lax = ssl.create_default_context()
        lax.check_hostname, lax.verify_mode = False, ssl.CERT_NONE
        try:
            with socket.create_connection((host, porta), timeout=timeout) as s, lax.wrap_socket(s, server_hostname=sni or host) as t:
                der = t.getpeercert(binary_form=True)
        except OSError as e2:
            return {**out, "errore": f"{type(e2).__name__}: {e2}"}
    except OSError as e:
        return {**out, "errore": f"{type(e).__name__}: {e}"}
    c = _decodifica_der(der)
    scade = int(ssl.cert_time_to_seconds(c["notAfter"])) if c.get("notAfter") else None
    da = int(ssl.cert_time_to_seconds(c["notBefore"])) if c.get("notBefore") else None
    scad = stato_scadenza(scade)
    # Certificati di pochi giorni (Caddy: 12 ore) si rinnovano da soli: avvisa solo se sono già scaduti.
    automatico = bool(scade and da and scade - da <= DURATA_AUTOMATICA)
    if automatico and scad["stato"] == "presto":
        scad["stato"] = "ok"
    return {
        **out, "cn": _nome(c.get("subject")), "emittente": _nome(c.get("issuer")),
        "nomi": [v for _, v in c.get("subjectAltName", ())], "scade": scade, "automatico": automatico,
        "impronta": hashlib.sha256(der).hexdigest(), **scad,
    }


async def sonde(punti: list[dict], ca: str) -> list[dict]:
    """punti: [{"nome", "host", "porta", "sni"}] → stesse voci con l'esito della sonda, in parallelo."""
    async def una(p):
        r = await asyncio.to_thread(sonda_tls, p["host"], p.get("porta", 443), p.get("sni"), ca)
        return {"fonte": "tls", "tipo": "servizio", **p, **r}
    return list(await asyncio.gather(*(una(p) for p in punti)))


class Trust:
    def __init__(self, scr: Scrittura):
        self.scr = scr

    async def elenco(self) -> dict:
        ca = await self.scr.opn.rows("trust/ca/search")
        cert = await self.scr.opn.rows("trust/cert/search")
        nomi_ca = {c.get("refid"): c.get("descr") or c.get("commonname") for c in ca}
        impronte_ca = {}
        for c in ca:  # per riconoscere la CA di casa già importata
            try:
                impronte_ca[impronta(c.get("crt_payload") or "")] = c.get("uuid")
            except (ValueError, ssl.SSLError):
                pass
        firmati: dict[str, int] = {}
        for c in cert:
            if c.get("caref"):
                firmati[c["caref"]] = firmati.get(c["caref"], 0) + 1
        righe_ca = [riga_trust(c, "ca", nomi_ca) for c in ca]
        for r in righe_ca:  # OPNsense non conta come "in uso" una CA che firma solo certificati
            r["firma"] = firmati.get(r["refid"], 0)
        return {"ca": righe_ca,
                "certificati": [riga_trust(c, "cert", nomi_ca) for c in cert],
                "impronte_ca": impronte_ca}

    async def importa_ca(self, pem: str) -> dict:
        if impronta(pem) in (await self.elenco())["impronte_ca"]:
            raise ErroreAzione("La CA di casa è già nel Trust di OPNsense")
        r = await self.scr.post("trust/ca/add", {"ca": {"action": "existing", "descr": DESCR_CA_CASA,
                                                        "crt_payload": pem.strip() + "\n"}})
        if r.get("result") != "saved":
            raise ErroreAzione(f"OPNsense non ha importato la CA: {r.get('validations') or r}")
        return {"uuid": r.get("uuid")}

    async def elimina_ca(self, uuid: str) -> None:
        voce = next((c for c in (await self.elenco())["ca"] if c["uuid"] == uuid), None)
        if not voce:
            raise ErroreAzione("CA sconosciuta")
        if not voce["modificabile"]:
            raise ErroreAzione("owlnest toglie solo le CA che ha importato lui")
        if voce["firma"]:
            raise ErroreAzione(f"Questa CA firma {voce['firma']} certificati del Trust (es. quello della GUI): toglierla li renderebbe non validi")
        if voce["in_uso"]:
            raise ErroreAzione("Questa CA è in uso in OPNsense: toglila prima da dove è usata")
        r = await self.scr.post(f"trust/ca/del/{uuid}")
        if r.get("result") != "deleted":
            raise ErroreAzione(f"OPNsense non ha tolto la CA: {r}")
