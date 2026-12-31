"""Client per OPNsense, ubus degli AP OpenWrt e OpenWISP. Solo lettura."""
from __future__ import annotations

import ipaddress
import logging

import httpx

from . import config
from .merge import banda

log = logging.getLogger("owlnest.sources")
SESSIONE_NULLA = "0" * 32


class OPNsense:
    def __init__(self, url: str, key: str, secret: str, ca: str):
        self.c = httpx.AsyncClient(base_url=url.rstrip("/") + "/api/", auth=(key, secret), verify=ca, timeout=15)

    async def get(self, path: str) -> dict:
        r = await self.c.get(path)
        r.raise_for_status()
        return r.json()

    async def rows(self, path: str) -> list[dict]:
        sep = "&" if "?" in path else "?"
        return (await self.get(f"{path}{sep}rowCount=-1")).get("rows", [])

    async def stato(self) -> dict:
        info = await self.get("diagnostics/system/system_information")
        tempo = await self.get("diagnostics/system/system_time")
        risorse = await self.get("diagnostics/system/system_resources")
        iface = (await self.get("interfaces/overview/interfaces_info")).get("rows", [])
        traffico = (await self.get("diagnostics/traffic/interface")).get("interfaces", {})
        return {"info": info, "tempo": tempo, "risorse": risorse, "interfacce": iface, "traffico": traffico}

    async def dispositivi(self) -> dict:
        try:  # indirizzi IPv6 visti in rete; senza privilegio l'elenco resta senza
            ndp = await self.rows("diagnostics/interface/search_ndp")
        except httpx.HTTPStatusError:
            ndp = []
        return {
            "ndp": ndp,
            "leases": await self.rows("dnsmasq/leases/search"),
            "static_hosts": await self.rows("dnsmasq/settings/search_host"),
            "arp": await self.rows("diagnostics/interface/search_arp"),
        }

    async def nomi_inversi(self, ips: list[str]) -> dict[str, str]:
        if not ips:
            return {}
        r = await self.c.get("diagnostics/dns/reverse_lookup", params=[("address[]", ip) for ip in ips])
        r.raise_for_status()
        return r.json()

    async def discovery(self) -> list[dict]:
        return await self.rows("hostdiscovery/service/search")


def collegamento(x: dict) -> dict:
    """Voce di iwinfo assoclist -> standard, larghezza, flussi (verso il client), rumore, secondi collegato."""
    tx = x.get("tx") or {}
    standard = next((n for k, n in (("eht", "Wi‑Fi 7"), ("he", "Wi‑Fi 6"), ("vht", "Wi‑Fi 5"), ("ht", "Wi‑Fi 4")) if tx.get(k)),
                    "802.11a/b/g")
    flussi = tx.get("nss") or (tx["mcs"] // 8 + 1 if tx.get("ht") and isinstance(tx.get("mcs"), int) else None)
    return {"standard": standard, "larghezza": tx.get("mhz"), "flussi": flussi, "rumore": x.get("noise"),
            "da_secondi": x.get("connected_time")}


class UbusAP:
    """Un access point OpenWrt raggiunto via JSON-RPC (/ubus) con l'utente rpcd 'hub'.

    Con url https:// il certificato dell'AP deve essere firmato dalla CA di casa (tools/https-ap.sh).
    """

    def __init__(self, nome: str, url: str, user: str, password: str, ca: str | bool = True):
        self.nome, self.url, self.user, self.password = nome, url, user, password
        self.riserva = ""   # provata se la prima e' rifiutata: durante il cambio di password valgono tutte e due
        self.sid: str | None = None
        self.c = httpx.AsyncClient(timeout=6, verify=ca)

    async def _rpc(self, sid: str, obj: str, metodo: str, args: dict | None = None, timeout: float | None = None):
        r = await self.c.post(self.url, json={"jsonrpc": "2.0", "id": 1, "method": "call", "params": [sid, obj, metodo, args or {}]},
                              timeout=timeout or self.c.timeout)
        r.raise_for_status()
        d = r.json()
        if "error" in d:
            return d["error"].get("code", -1), None
        res = d.get("result", [-1])
        return res[0], (res[1] if len(res) > 1 else None)

    async def _login(self) -> None:
        code, data = await self._rpc(SESSIONE_NULLA, "session", "login", {"username": self.user, "password": self.password})
        if code == 6 and self.riserva:
            code, data = await self._rpc(SESSIONE_NULLA, "session", "login", {"username": self.user, "password": self.riserva})
            if code == 0:
                self.password, self.riserva = self.riserva, self.password
        if code != 0:
            raise RuntimeError(f"login ubus fallito su {self.nome} (codice {code})")
        self.sid = data["ubus_rpc_session"]

    async def call(self, obj: str, metodo: str, args: dict | None = None, timeout: float | None = None):
        if not self.sid:
            await self._login()
        code, data = await self._rpc(self.sid, obj, metodo, args, timeout)
        if code in (6, -32002):  # sessione scaduta o negata: un nuovo login e un altro tentativo
            await self._login()
            code, data = await self._rpc(self.sid, obj, metodo, args, timeout)
        if code == 6:
            raise PermissionError(f"{self.nome}: {obj}.{metodo} non permesso all'utente hub (AP in sola lettura?)")
        if code != 0:
            raise RuntimeError(f"{self.nome}: {obj}.{metodo} -> codice {code}")
        return data or {}

    async def accetta(self, password: str) -> bool:
        """L'AP fa entrare con questa password? Non cambia quella in uso."""
        return (await self._rpc(SESSIONE_NULLA, "session", "login", {"username": self.user, "password": password}))[0] == 0

    async def esegui_script(self, percorso: str, parametro: str) -> bool:
        """Lancia uno script sull'AP con una sessione nuova, perche' rpcd legge i permessi al login. False se manca o e' vietato."""
        await self._login()
        code, d = await self._rpc(self.sid, "file", "exec", {"command": percorso, "params": [parametro]})
        return code == 0 and (d or {}).get("code") == 0

    # --- azioni istantanee (gruppo ACL owlnest-act) ---
    async def disconnetti(self, iface: str, mac: str, ban_ms: int = 0) -> None:
        await self.call(f"hostapd.{iface}", "del_client", {"addr": mac, "reason": 5, "deauth": True, "ban_time": ban_ms})

    async def vicino_proprio(self, iface: str) -> str:
        v = (await self.call(f"hostapd.{iface}", "rrm_nr_get_own")).get("value") or []
        if len(v) < 3:
            raise RuntimeError(f"{self.nome}: {iface} senza neighbor report (802.11k spento?)")
        return v[2]

    async def sposta(self, iface: str, mac: str, vicini: list[str]) -> None:
        await self.call(f"hostapd.{iface}", "bss_transition_request", {
            "addr": mac, "disassociation_imminent": True, "disassociation_timer": 20,
            "validity_period": 30, "abridged": True, "neighbors": vicini})

    async def scansione(self, iface: str) -> list[dict]:
        return (await self.call("iwinfo", "scan", {"device": iface}, timeout=30)).get("results", [])

    async def radio_fisiche(self) -> dict[str, str]:
        """Radio configurate sull'AP: {"radio0": "2g", "radio1": "5g", ...} (dalla configurazione UCI)."""
        v = (await self.call("uci", "get", {"config": "wireless", "type": "wifi-device"})).get("values") or {}
        return {nome: x.get("band", "") for nome, x in v.items()}

    async def radio_dettagli(self) -> dict[str, dict]:
        """Radio dell'AP con impostazioni attuali e canali consentiti dal paese."""
        v = (await self.call("uci", "get", {"config": "wireless", "type": "wifi-device"})).get("values") or {}
        out = {}
        for nome, x in sorted(v.items()):
            try:  # iwinfo vuole il phy, non "radio0"; una radio guasta non deve nascondere le altre
                phy = (await self.call("iwinfo", "phyname", {"section": nome}))["phyname"]
                freq = (await self.call("iwinfo", "freqlist", {"device": phy})).get("results", [])
                modi = (await self.call("iwinfo", "info", {"device": phy})).get("htmodes", [])
            except (RuntimeError, KeyError) as e:
                log.warning("%s %s: %s", self.nome, nome, e)
                freq, modi = [], []
            out[nome] = {"banda": x.get("band", ""), "htmodes": modi, "attuale": {k: x.get(k, "") for k in ("channel", "htmode", "txpower")},
                         "canali": [f["channel"] for f in freq if not f.get("restricted")
                                     and str(f.get("band", "")) in ("", x.get("band", "")[:1])]}
        return out

    async def lan_semplice(self) -> bool:
        """True se br-lan.<vlan> funziona: la LAN è br-lan, senza filtro VLAN sul ponte (sezioni bridge-vlan)."""
        v = (await self.call("uci", "get", {"config": "network"})).get("values") or {}
        return (v.get("lan") or {}).get("device") == "br-lan" and not any(x.get(".type") == "bridge-vlan" for x in v.values())

    async def vede_vlan(self, rete_lan: str) -> bool:
        """True se l'AP fa da ponte sulla LAN del router: solo così una rete su br-lan(.vlan) arriva a destinazione."""
        if not await self.lan_semplice():
            return False
        rete = ipaddress.ip_network(rete_lan, strict=False)
        for i in (await self.call("network.interface", "dump")).get("interface", []):
            if i.get("interface") == "lan":
                return any(ipaddress.ip_address(a["address"]) in rete for a in i.get("ipv4-address", []))
        return False

    async def riavvia(self) -> None:
        await self.call("system", "reboot")

    async def firmware(self, azione: str) -> str:
        """Lancia /etc/owlnest/firmware.sh (controlla | aggiorna | stato): l'unico comando che l'ACL permette."""
        r = await self.call("file", "exec", {"command": f"/etc/{config.ident()}/firmware.sh", "params": [azione]}, timeout=20)
        if r.get("code") != 0:
            raise RuntimeError((r.get("stderr") or "firmware.sh fallito").strip())
        return r.get("stdout") or ""

    async def stato(self) -> dict:
        board = await self.call("system", "board")
        sysinfo = await self.call("system", "info")
        radio, clienti = [], []
        for dev in (await self.call("iwinfo", "devices")).get("devices", []):
            info = await self.call("iwinfo", "info", {"device": dev})
            if info.get("mode") != "Master":
                continue
            try:
                cl = (await self.call(f"hostapd.{dev}", "get_clients")).get("clients", {})
            except RuntimeError as e:
                log.warning("%s", e)
                cl = {}
            b = banda(info.get("frequency"))
            radio.append({"iface": dev, "ssid": info.get("ssid"), "canale": info.get("channel"), "banda": b,
                          "bssid": (info.get("bssid") or "").lower(),
                          "txpower": info.get("txpower"), "clienti": len(cl)})
            try:  # dettagli del collegamento (standard, larghezza, flussi): se mancano, l'AP resta online
                assoc = (await self.call("iwinfo", "assoclist", {"device": dev})).get("results", [])
            except (RuntimeError, PermissionError) as e:
                log.warning("%s", e)
                assoc = []
            dettagli = {str(x.get("mac", "")).lower(): collegamento(x) for x in assoc}
            for mac, c in cl.items():
                if not c.get("assoc"):
                    continue
                clienti.append({
                    "mac": mac, "ap": self.nome, "iface": dev, "ssid": info.get("ssid"), "band": b,
                    "signal": c.get("signal"),
                    "rx_rate": (c.get("rate") or {}).get("rx"), "tx_rate": (c.get("rate") or {}).get("tx"),
                    "rx_bytes": (c.get("bytes") or {}).get("rx"), "tx_bytes": (c.get("bytes") or {}).get("tx"),
                    **dettagli.get(mac.lower(), {}),
                })
        return {
            "nome": self.nome, "online": True, "hostname": board.get("hostname"), "modello": board.get("model"),
            "versione": (board.get("release") or {}).get("description"), "uptime": sysinfo.get("uptime"),
            "radio": radio, "clienti": clienti,
        }


class OpenWISP:
    def __init__(self, url: str, token: str, ca: str | bool = True):
        # ca = file della CA di casa che firma il certificato di OpenWISP (fase 5); False solo per prove.
        self.c = httpx.AsyncClient(base_url=url.rstrip("/") + "/api/v1/", headers={"Authorization": f"Bearer {token}"},
                                   verify=ca, timeout=15)

    async def _tutti(self, path: str) -> list[dict]:
        out, url = [], path
        while url:
            r = await self.c.get(url)
            r.raise_for_status()
            d = r.json()
            out += d.get("results", [])
            url = d.get("next")
        return out

    async def dispositivi(self) -> list[dict]:
        return [{
            "id": x.get("id"), "nome": x.get("name"), "mac": (x.get("mac_address") or "").lower(), "ip": x.get("last_ip"),
            "os": x.get("os"), "config": (x.get("config") or {}).get("status"),
            "salute": (x.get("monitoring") or {}).get("status"), "gruppo": x.get("group"),
        } for x in await self._tutti("monitoring/device/")]

    async def gruppo(self, nome: str) -> dict:
        g = next((x for x in await self._tutti("controller/group/") if x.get("name") == nome), None)
        if not g:
            raise LookupError(f"gruppo OpenWISP '{nome}' non trovato")
        return g

    async def imposta_contesto(self, gruppo: dict, contesto: dict, templates: list[str] | None = None) -> dict:
        # ATTENZIONE: una PATCH senza "templates" svuota i template del gruppo (provato il 06/12/2026,
        # OpenWISP 1.3.3) e OpenWISP toglie la configurazione dagli AP. Si rimandano sempre quelli attuali
        # (o quelli voluti, per accendere o spegnere la rete ospiti).
        templates = list(templates if templates is not None else gruppo.get("templates") or [])
        if not templates:
            raise RuntimeError(f"il gruppo {gruppo.get('name')} non ha template: modifica annullata")
        r = await self.c.patch(f"controller/group/{gruppo['id']}/", json={"context": contesto, "templates": templates})
        r.raise_for_status()
        d = r.json()
        if sorted(d.get("templates") or []) != sorted(templates):
            raise RuntimeError("OpenWISP ha cambiato i template del gruppo: controlla subito il gruppo")
        return d

    async def template(self, nome: str) -> dict:
        t = next((x for x in await self._tutti("controller/template/") if x.get("name") == nome), None)
        if not t:
            raise LookupError(f"template OpenWISP '{nome}' non trovato")
        return t

    async def template_id(self, nome: str) -> str:
        return (await self.template(nome))["id"]

    async def imposta_config_template(self, template_id: str, cfg: dict) -> dict:
        r = await self.c.patch(f"controller/template/{template_id}/", json={"config": cfg})
        if r.status_code >= 400:  # senza r.text: può contenere le password
            raise RuntimeError(f"OpenWISP ha rifiutato la configurazione Wi‑Fi (errore {r.status_code})")
        return r.json()

    async def imposta_gruppo_dispositivo(self, device_id: str, gruppo_id: str | None) -> None:
        r = await self.c.patch(f"controller/device/{device_id}/", json={"group": gruppo_id})
        r.raise_for_status()


class AdGuard:
    """AdGuard Home su OPNsense (porta 3000, solo HTTP sulla LAN): client persistenti per dispositivo."""

    def __init__(self, url: str, utente: str, password: str):
        self.c = httpx.AsyncClient(base_url=url.rstrip("/") + "/control/", auth=(utente, password), timeout=10)

    async def _post(self, path: str, dati: dict) -> None:
        r = await self.c.post(path, json=dati)
        if r.status_code >= 400:
            raise RuntimeError(f"AdGuard {path}: {r.status_code} {r.text.strip()[:200]}")

    async def clienti(self) -> list[dict]:
        r = await self.c.get("clients")
        r.raise_for_status()
        return r.json().get("clients") or []

    async def servizi(self) -> list[dict]:
        r = await self.c.get("blocked_services/all")
        r.raise_for_status()
        return [{"id": s["id"], "nome": s.get("name") or s["id"]} for s in r.json().get("blocked_services", [])]

    async def aggiungi(self, dati: dict) -> None:
        await self._post("clients/add", dati)

    async def aggiorna(self, nome: str, dati: dict) -> None:
        await self._post("clients/update", {"name": nome, "data": dati})

    async def elimina(self, nome: str) -> None:
        await self._post("clients/delete", {"name": nome})
