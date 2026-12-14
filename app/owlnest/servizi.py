"""Fase 2b: porte aperte (port forward), VPN WireGuard, aggiornamenti e backup di OPNsense.

Ogni modifica alla configurazione passa da Scrittura.in_sicurezza (revisione annotata,
controllo dopo, ritorno automatico se OPNsense o il DNS non rispondono).
"""
from __future__ import annotations

import io
import ipaddress
import re

import qrcode
import qrcode.image.svg

from . import config
from .azioni import ErroreAzione, Scrittura

PREFISSO_INOLTRO = f"{config.ident()}: "
PROTOCOLLI = ("tcp", "udp", "tcp/udp")
NOME_VPN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")


# --- validazione --------------------------------------------------------------
def valida_porta(v) -> int:
    try:
        p = int(str(v).strip())
    except (TypeError, ValueError):
        raise ErroreAzione("Porta non valida") from None
    if not 1 <= p <= 65535:
        raise ErroreAzione("La porta deve essere tra 1 e 65535")
    return p


def valida_descrizione(v: str) -> str:
    v = re.sub(r"\s+", " ", (v or "").strip())
    if not v or len(v) > 60 or any(c in v for c in "<>\"'&"):
        raise ErroreAzione("Descrizione obbligatoria, max 60 caratteri, senza < > \" ' &")
    return v


def valida_nome_vpn(v: str) -> str:
    v = re.sub(r"\s+", "-", (v or "").strip())
    if not NOME_VPN_RE.match(v):
        raise ErroreAzione("Nome non valido: lettere, cifre, - _ . (max 32)")
    return v


def porte_di(spec: str) -> set[int]:
    """'443' → {443}; '1000-1002' → {1000,1001,1002}; alias o vuoto → insieme vuoto."""
    spec = (spec or "").strip()
    if re.fullmatch(r"\d+", spec):
        return {int(spec)}
    m = re.fullmatch(r"(\d+)[-:](\d+)", spec)
    if m:
        a, b = sorted((int(m[1]), int(m[2])))
        return set(range(a, min(b, 65535) + 1))
    return set()


def protocolli_di(p: str) -> set[str]:
    p = (p or "").lower()
    return {"tcp", "udp"} if p in ("", "tcp/udp", "any") else {p}


def prossimo_ip_vpn(rete: str, usati: list[str]) -> str:
    """Primo indirizzo libero della rete VPN: salta indirizzo di rete, broadcast e quelli già usati."""
    net = ipaddress.ip_network(rete, strict=False)
    presi = {ipaddress.ip_interface(u).ip for u in usati if u}
    for h in net.hosts():
        if h not in presi:
            return f"{h}/32"
    raise ErroreAzione("Nessun indirizzo libero nella rete VPN")


def conf_wireguard(*, privkey: str, indirizzo: str, dns: str, server_pubkey: str, psk: str,
                   endpoint: str, allowed_ips: str) -> str:
    righe = ["[Interface]", f"PrivateKey = {privkey}", f"Address = {indirizzo}"]
    if dns:
        righe.append(f"DNS = {dns}")
    righe += ["", "[Peer]", f"PublicKey = {server_pubkey}", f"PresharedKey = {psk}",
              f"AllowedIPs = {allowed_ips}", f"Endpoint = {endpoint}", "PersistentKeepalive = 25", ""]
    return "\n".join(righe)


def qr_svg(testo: str) -> str:
    img = qrcode.make(testo, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode()


# --- porte aperte -------------------------------------------------------------
class Inoltri:
    def __init__(self, scr: Scrittura):
        self.scr = scr

    async def elenco(self) -> list[dict]:
        out = []
        for r in await self.scr.opn.rows("firewall/d_nat/search_rule"):
            if r.get("is_automatic"):
                continue
            descr = r.get("descr") or ""
            out.append({
                "uuid": r["uuid"], "attivo": r.get("disabled") != "1",
                "protocollo": r.get("protocol") or "any", "interfaccia": r.get("interface"),
                "porta_esterna": r.get("destination.port") or "", "ip": r.get("target") or "",
                "porta_interna": r.get("local-port") or "", "sorgente": r.get("source.network") or "",
                "descrizione": descr.removeprefix(PREFISSO_INOLTRO),
                "gestito": descr.startswith(PREFISSO_INOLTRO),
            })
        return out

    async def regola(self, uuid: str) -> dict:
        if not re.fullmatch(r"[0-9a-f-]{36}", uuid or ""):
            raise ErroreAzione("Regola non valida")
        r = next((x for x in await self.elenco() if x["uuid"] == uuid), None)
        if not r:
            raise ErroreAzione("Regola non trovata")
        if not r["gestito"]:
            raise ErroreAzione("Questa regola non è stata creata da owlnest: modificala in OPNsense")
        return r

    async def conflitto(self, protocollo: str, porta: int, porte_riservate: dict[int, str]) -> str | None:
        if porta in porte_riservate:
            return f"la porta {porta} è usata {porte_riservate[porta]}"
        for r in await self.elenco():
            if r["interfaccia"] == "wan" and porta in porte_di(r["porta_esterna"]) \
                    and protocolli_di(protocollo) & protocolli_di(r["protocollo"]):
                return f"la porta {porta} è già inoltrata a {r['ip']} ({r['descrizione']})"
        return None

    async def aggiungi(self, *, protocollo: str, porta_esterna: int, ip: str, porta_interna: int, descrizione: str) -> dict:
        regola = {
            "disabled": "0", "interface": "wan", "ipprotocol": "inet", "protocol": protocollo,
            "source": {"network": "", "port": "", "not": "0"},
            "destination": {"network": "wanip", "port": str(porta_esterna), "not": "0"},
            "target": ip, "local-port": str(porta_interna), "pass": "pass", "natreflection": "",
            "log": "0", "descr": PREFISSO_INOLTRO + descrizione,
        }
        r = await self.scr.post("firewall/d_nat/add_rule", {"rule": regola})
        await self.scr.post("firewall/d_nat/apply")
        return {"uuid": r.get("uuid"), "regola": {k: regola[k] for k in ("protocol", "target", "local-port", "descr")}}

    async def attiva(self, uuid: str, attivo: bool) -> dict:
        await self.regola(uuid)
        # qui il secondo parametro è "disabled", non "enabled"
        await self.scr.post(f"firewall/d_nat/toggle_rule/{uuid}/{0 if attivo else 1}")
        await self.scr.post("firewall/d_nat/apply")
        return {}

    async def elimina(self, uuid: str) -> dict:
        r = await self.regola(uuid)
        await self.scr.post(f"firewall/d_nat/del_rule/{uuid}")
        await self.scr.post("firewall/d_nat/apply")
        return {"eliminata": r}


# --- VPN WireGuard -------------------------------------------------------------
class VPN:
    def __init__(self, scr: Scrittura, endpoint: str = ""):
        self.scr = scr
        self.endpoint_conf = endpoint  # OWLNEST_WG_ENDPOINT: vince su quello scritto in OPNsense

    async def server(self) -> dict:
        servers = await self.scr.opn.rows("wireguard/server/search_server")
        if not servers:
            raise ErroreAzione("Nessun server WireGuard configurato in OPNsense")
        s = servers[0]
        return {"uuid": s["uuid"], "nome": s.get("name"), "attivo": s.get("enabled") == "1",
                "porta": s.get("port"), "rete": s.get("tunneladdress", "").split(",")[0].strip(),
                "dns": s.get("peer_dns") or "", "pubkey": s.get("pubkey")}

    async def endpoint(self, srv: dict, clienti: list[dict]) -> str:
        if self.endpoint_conf:
            return self.endpoint_conf
        # Indirizzo che usano già gli altri dispositivi VPN (più affidabile del campo del server).
        for c in clienti:
            if c.get("serveraddress"):
                return f"{c['serveraddress']}:{c.get('serverport') or srv['porta']}"
        info = await self.scr.opn.get(f"wireguard/client/get_server_info/{srv['uuid']}")
        if info.get("endpoint"):
            return info["endpoint"]
        raise ErroreAzione("Indirizzo pubblico della VPN sconosciuto: imposta OWLNEST_WG_ENDPOINT")

    async def stato(self) -> dict:
        srv = await self.server()
        clienti = await self.scr.opn.rows("wireguard/client/search_client")
        show = (await self.scr.opn.get("wireguard/service/show")).get("rows", [])
        per_ip = {r.get("allowed-ips"): r for r in show if r.get("type") == "peer"}
        disp = []
        for c in clienti:
            if srv["uuid"] not in (c.get("servers") or ""):
                continue
            s = per_ip.get(c.get("tunneladdress"), {})
            disp.append({
                "uuid": c["uuid"], "nome": c.get("name"), "attivo": c.get("enabled") == "1",
                "indirizzo": c.get("tunneladdress"), "online": s.get("peer-status") == "online",
                "ultimo_contatto": int(s.get("latest-handshake") or 0) or None,  # epoch in secondi
                "da": s.get("endpoint") if s.get("latest-handshake") else None,
                "rx": s.get("transfer-rx"), "tx": s.get("transfer-tx"),
            })
        return {"server": {k: srv[k] for k in ("nome", "attivo", "porta", "rete", "dns")},
                "endpoint": await self.endpoint(srv, clienti), "dispositivi": disp}

    async def aggiungi(self, nome: str, tutto_traffico: bool, rete_lan: str) -> dict:
        """Crea il peer e ritorna la configurazione da importare (la chiave privata non viene salvata)."""
        srv = await self.server()
        clienti = await self.scr.opn.rows("wireguard/client/search_client")
        if any((c.get("name") or "").lower() == nome.lower() for c in clienti):
            raise ErroreAzione(f"Esiste già un dispositivo VPN chiamato {nome}")
        endpoint = await self.endpoint(srv, clienti)
        host, _, porta = endpoint.rpartition(":")
        chiavi, psk = await self._chiavi()
        indirizzo = prossimo_ip_vpn(srv["rete"], [c.get("tunneladdress", "") for c in clienti] + [srv["rete"]])
        r = await self.scr.post("wireguard/client/add_client", {"client": {
            "enabled": "1", "name": nome, "pubkey": chiavi["pubkey"], "psk": psk, "tunneladdress": indirizzo,
            "serveraddress": host, "serverport": porta, "servers": srv["uuid"], "keepalive": ""}})
        await self.scr.post("wireguard/service/reconfigure")
        return {"uuid": r.get("uuid"), "indirizzo": indirizzo, "endpoint": endpoint,
                "_conf": self._conf(srv, chiavi["privkey"], psk, indirizzo, endpoint, tutto_traffico, rete_lan)}

    async def rigenera(self, uuid: str, tutto_traffico: bool, rete_lan: str) -> dict:
        """Chiavi nuove per un dispositivo già creato: il file di prima smette di funzionare."""
        c = await self.cliente(uuid)
        srv = await self.server()
        if srv["uuid"] not in (c.get("servers") or ""):
            raise ErroreAzione("Questo dispositivo non è di questo server VPN")
        endpoint = await self.endpoint(srv, await self.scr.opn.rows("wireguard/client/search_client"))
        chiavi, psk = await self._chiavi()
        # si rimandano tutti i campi: senza "servers" OPNsense staccherebbe il peer dal server
        fissi = {k: c.get(k) or "" for k in ("enabled", "name", "tunneladdress", "serveraddress", "serverport", "servers", "keepalive")}
        await self.scr.post(f"wireguard/client/set_client/{uuid}", {"client": {**fissi, "pubkey": chiavi["pubkey"], "psk": psk}})
        dopo = await self.cliente(uuid)
        if dopo.get("pubkey") != chiavi["pubkey"] or any((dopo.get(k) or "") != v for k, v in fissi.items()):
            raise ErroreAzione("OPNsense non ha salvato il dispositivo come previsto")
        await self.scr.post("wireguard/service/reconfigure")
        return {"nome": c.get("name"), "indirizzo": c.get("tunneladdress"),
                "_conf": self._conf(srv, chiavi["privkey"], psk, c.get("tunneladdress"), endpoint, tutto_traffico, rete_lan)}

    async def _chiavi(self) -> tuple[dict, str]:
        chiavi = await self.scr.opn.get("wireguard/server/key_pair")
        psk = (await self.scr.opn.get("wireguard/client/psk")).get("psk")
        if not (chiavi.get("pubkey") and chiavi.get("privkey") and psk):
            raise ErroreAzione("OPNsense non ha generato le chiavi")
        return chiavi, psk

    @staticmethod
    def _conf(srv: dict, privkey: str, psk: str, indirizzo: str, endpoint: str, tutto_traffico: bool, rete_lan: str) -> str:
        """Solo verso il browser, mai nel registro."""
        allowed = "0.0.0.0/0" if tutto_traffico else ", ".join(
            [str(ipaddress.ip_network(rete_lan, strict=False)), str(ipaddress.ip_network(srv["rete"], strict=False))])
        return conf_wireguard(privkey=privkey, indirizzo=indirizzo, dns=srv["dns"],
                              server_pubkey=srv["pubkey"], psk=psk, endpoint=endpoint, allowed_ips=allowed)

    async def cliente(self, uuid: str) -> dict:
        if not re.fullmatch(r"[0-9a-f-]{36}", uuid or ""):
            raise ErroreAzione("Dispositivo VPN non valido")
        c = next((x for x in await self.scr.opn.rows("wireguard/client/search_client") if x["uuid"] == uuid), None)
        if not c:
            raise ErroreAzione("Dispositivo VPN non trovato")
        return c

    async def attiva(self, uuid: str, attivo: bool) -> dict:
        c = await self.cliente(uuid)
        await self.scr.post(f"wireguard/client/toggle_client/{uuid}/{1 if attivo else 0}")
        await self.scr.post("wireguard/service/reconfigure")
        return {"nome": c.get("name")}

    async def elimina(self, uuid: str) -> dict:
        c = await self.cliente(uuid)
        await self.scr.post(f"wireguard/client/del_client/{uuid}")
        await self.scr.post("wireguard/service/reconfigure")
        return {"nome": c.get("name"), "indirizzo": c.get("tunneladdress")}


# --- aggiornamenti e backup ----------------------------------------------------
class Sistema:
    def __init__(self, scr: Scrittura):
        self.scr = scr

    async def firmware(self) -> dict:
        s = await self.scr.opn.get("core/firmware/status")
        corso = await self.scr.opn.get("core/firmware/upgradestatus")
        pacchetti = [{"nome": p.get("name"), "da": p.get("current_version"), "a": p.get("new_version")}
                     for p in (s.get("upgrade_packages") or []) + (s.get("new_packages") or [])]
        return {
            "versione": s.get("product_version") or (s.get("product") or {}).get("CORE_PKGVERSION"),
            "sistema": s.get("os_version"), "ultimo_controllo": s.get("last_check"),
            "stato": s.get("status"), "messaggio": s.get("status_msg"),
            "aggiornamenti": len(pacchetti), "pacchetti": pacchetti[:50],
            "download": s.get("download_size"), "riavvio": s.get("needs_reboot") == "1",
            "major": s.get("upgrade_major_version") or "", "in_corso": corso.get("status") == "running",
        }

    async def cerca(self) -> dict:
        return await self.scr.post("core/firmware/check")

    async def aggiorna(self) -> dict:
        f = await self.firmware()
        if f["in_corso"]:
            raise ErroreAzione("Un'operazione sul firmware è già in corso")
        if f["stato"] != "update" or not f["aggiornamenti"]:
            raise ErroreAzione("Nessun aggiornamento minore da installare: cerca prima gli aggiornamenti")
        await self.scr.post("core/firmware/update")
        return {"versione_prima": f["versione"], "pacchetti": f["aggiornamenti"], "riavvio": f["riavvio"]}

    async def revisioni(self) -> list[dict]:
        items = (await self.scr.opn.get("core/backup/backups/this")).get("items", [])
        return [{"id": x["id"], "ts": float(x["time"]), "descrizione": x.get("description"),
                 "utente": x.get("username"), "dimensione": x.get("filesize")}
                for x in sorted(items, key=lambda x: float(x["time"]), reverse=True)]

    async def scarica(self) -> tuple[bytes, str]:
        r = await self.scr.opn.c.get("core/backup/download/this")
        r.raise_for_status()
        if not r.content.lstrip().startswith(b"<?xml"):
            raise ErroreAzione("OPNsense non ha restituito un config.xml")
        nome = re.search(r'filename="?([^";]+)', r.headers.get("content-disposition", ""))
        return r.content, (nome[1] if nome else "config-opnsense.xml")
