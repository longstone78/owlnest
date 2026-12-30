"""Unione per MAC address dei dati di OPNsense, degli AP OpenWrt e di OpenWISP.

Funzioni pure, senza rete: i dati grezzi entrano, l'elenco dispositivi esce.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from .oui import mac_privato, produttore

# Interfacce di OPNsense da non considerare "rete di casa".
INTERFACCE_ESCLUSE = {"WAN", "Loopback"}
# Dispositivi visti dalla host discovery entro questo tempo restano nell'elenco (offline).
GIORNI_STORICO = 30


def norm_mac(mac: str | None) -> str:
    return (mac or "").strip().lower()


def _ipv4(ip: str | None) -> bool:
    try:
        return isinstance(ipaddress.ip_address(ip or ""), ipaddress.IPv4Address)
    except ValueError:
        return False


def _parse_ts(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def banda(freq_mhz: int | None) -> str:
    if not freq_mhz:
        return ""
    if freq_mhz < 3000:
        return "2,4 GHz"
    if freq_mhz < 5925:
        return "5 GHz"
    return "6 GHz"


def unisci_dispositivi(
    *,
    leases: list[dict],
    static_hosts: list[dict],
    arp: list[dict],
    discovery: list[dict],
    wifi_clients: list[dict],
    nomi_dns: dict[str, str] | None = None,
    ndp: list[dict] | None = None,
    adesso: datetime | None = None,
    annunci: dict[str, tuple[str, str]] | None = None,
) -> list[dict]:
    """Restituisce un dispositivo per MAC, ordinati: online prima, poi per nome.

    wifi_clients: [{mac, ap, iface, ssid, band, signal, rx_bytes, tx_bytes, rx_rate, tx_rate}]
    annunci: {mac: (nome con cui il dispositivo si annuncia, da dove viene)}, vedi nomi.annunci
    """
    adesso = adesso or datetime.now(timezone.utc)
    disp: dict[str, dict] = {}

    def d(mac: str) -> dict:
        return disp.setdefault(
            mac,
            {
                "mac": mac,
                "nome": "",
                "nome_annunciato": "",
                "nome_fonte": "",
                "ip": "",
                "produttore": "",
                "online": False,
                "connessione": "",
                "rete": "",
                "wifi": None,
                "ultimo_contatto": None,
                "ip_fisso": False,
                "fonti": [],
            },
        )

    def fonte(x: dict, f: str) -> None:
        if f not in x["fonti"]:
            x["fonti"].append(f)

    limite = adesso.timestamp() - GIORNI_STORICO * 86400
    for r in discovery:
        mac = norm_mac(r.get("ether_address"))
        if not mac or r.get("interface_name") in INTERFACCE_ESCLUSE or not _ipv4(r.get("ip_address")):
            continue
        visto = _parse_ts(r.get("last_seen"))
        if visto is None or visto.timestamp() < limite:
            continue
        x = d(mac)
        fonte(x, "discovery")
        if x["ultimo_contatto"] is None or visto > x["ultimo_contatto"]:
            x["ultimo_contatto"] = visto
            x["ip"] = r["ip_address"]
            x["rete"] = r.get("interface_name") or x["rete"]
        x["produttore"] = x["produttore"] or r.get("organization_name") or ""

    host_per_ip = {r["ip"]: r for r in static_hosts if r.get("ip") and not norm_mac(r.get("hwaddr"))}
    for r in static_hosts:
        mac = norm_mac(r.get("hwaddr"))
        if not mac:
            continue
        x = d(mac)
        fonte(x, "dnsmasq-host")
        x["ip_fisso"] = bool(r.get("ip"))
        x["nome"] = r.get("host") or x["nome"]
        if r.get("ip") and not x["ip"]:
            x["ip"] = r["ip"]

    for r in leases:
        mac = norm_mac(r.get("hwaddr"))
        if not mac:
            continue
        x = d(mac)
        fonte(x, "lease")
        if not x["nome"]:
            x["nome"] = r.get("hostname") or ""
        x["nome_annunciato"] = r.get("hostname") or ""
        # Un lease resta valido per ore dopo che il dispositivo ha cambiato rete: se e' stato visto altrove, vale dove e' stato visto.
        if not (x["ip"] and x["rete"] and r.get("if_descr") and x["rete"] != r["if_descr"]):
            x["ip"] = r.get("address") or x["ip"]
            x["rete"] = r.get("if_descr") or x["rete"]
        x["produttore"] = x["produttore"] or r.get("mac_info") or ""

    for r in arp:
        mac = norm_mac(r.get("mac"))
        if not mac or r.get("intf_description") in INTERFACCE_ESCLUSE or r.get("expired"):
            continue
        x = d(mac)
        fonte(x, "arp")
        x["online"] = True
        x["ip"] = r.get("ip") or x["ip"]
        x["rete"] = r.get("intf_description") or x["rete"]
        x["ultimo_contatto"] = adesso
        if not x["nome"]:
            x["nome"] = r.get("hostname") or ""
        x["produttore"] = x["produttore"] or r.get("manufacturer") or ""

    for c in wifi_clients:
        mac = norm_mac(c.get("mac"))
        if not mac:
            continue
        x = d(mac)
        fonte(x, "wifi")
        x["online"] = True
        x["connessione"] = "wifi"
        x["ultimo_contatto"] = adesso
        prec = x["wifi"]
        # Lo stesso client visto da due AP: vince il segnale più forte.
        if prec is None or (c.get("signal") or -999) > (prec.get("signal") or -999):
            x["wifi"] = {k: c.get(k) for k in ("ap", "iface", "ssid", "band", "signal", "rx_rate", "tx_rate", "rx_bytes", "tx_bytes",
                                                "standard", "larghezza", "flussi", "rumore", "da_secondi")}

    for x in disp.values():
        if not x["connessione"] and x["online"]:
            x["connessione"] = "lan"
        h = host_per_ip.get(x["ip"])
        if h and not x["nome"]:
            # Host statico senza MAC (solo nome DNS): si aggancia per IP.
            x["nome"] = h.get("host") or ""
        dns = (nomi_dns or {}).get(x["ip"], "")
        if not x["nome"] and dns and dns != x["ip"]:
            x["nome"] = dns.removesuffix(".internal")
        x["mac_privato"] = mac_privato(x["mac"])
        x["nome_annunciato"], x["nome_fonte"] = (annunci or {}).get(x["mac"]) or (x["nome_annunciato"], "DHCP" if x["nome_annunciato"] else "")
        # con un MAC privato il produttore si capisce solo dal nome: quello dato in rete, altrimenti quello annunciato
        x["produttore"] = x["produttore"] or produttore(x["mac"], x["nome"]) or produttore(x["mac"], x["nome_annunciato"])
        if not x["nome"]:   # il MAC solo se non c'e' proprio altro
            x["nome"] = x["nome_annunciato"] or x["produttore"] or x["ip"] or x["mac"]
        if isinstance(x["ultimo_contatto"], datetime):
            x["ultimo_contatto"] = x["ultimo_contatto"].isoformat()

    for r in ndp or []:  # solo indirizzi usabili: quelli fe80:: li ha chiunque
        mac, ip = norm_mac(r.get("mac")), str(r.get("ip") or "")
        if mac in disp and ":" in ip and not ip.lower().startswith("fe80"):
            disp[mac].setdefault("ipv6", []).append(ip)
    return sorted(disp.values(), key=lambda x: (not x["online"], x["nome"].lower()))


def qualita_segnale(dbm: int | None) -> int:
    """Da dBm a 0-4 tacche, come le icone del Fritz."""
    if dbm is None:
        return 0
    for soglia, tacche in ((-55, 4), (-65, 3), (-72, 2), (-80, 1)):
        if dbm >= soglia:
            return tacche
    return 0
