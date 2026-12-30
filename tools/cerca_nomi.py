#!/usr/bin/env python3
"""Chiede il nome ai dispositivi che non ne hanno ancora uno. Lo usa tools/ascolta_annunci.py; da solo prova degli indirizzi.

Sola lettura. A ogni indirizzo, anche oltre un router: NetBIOS (Windows, Samba), mDNS inverso (Linux, Apple, stampanti) e il nome
scritto nel certificato della pagina HTTPS. Nella propria rete anche UPnP (TV, lettori, router).
Uso: cerca_nomi.py 192.0.2.10 [192.0.2.11 ...]
"""
import json, re, socket, ssl, struct, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scoperta import ascolta_ssdp, dns_domanda, dns_leggi, tabella_arp   # noqa: E402

PORTE_TLS = (443, 8006, 8443, 9443, 5001)
GENERICI = {"www", "localhost", "fritz", "router", "gateway", "openwrt", "synology", "example", "server", "default", "invalid"}   # nomi di fabbrica


def chiedi_udp(ip: str, porta: int, dati: bytes, attesa: float = 1.5) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(attesa)
        try:
            s.connect((ip, porta))   # cosi' si accettano solo risposte di quell'indirizzo
            s.send(dati)
            return s.recv(4096)
        except OSError:
            return b""


def leggi_netbios(d: bytes) -> str:
    """Il nome del computer da una risposta "node status": nome unico con suffisso 0x00."""
    if len(d) < 57:
        return ""
    for i in range(d[56]):
        v = d[57 + i * 18:57 + (i + 1) * 18]
        if len(v) == 18 and v[15] == 0 and not v[16] & 0x80:
            return v[:15].decode("cp850", "replace").strip()
    return ""


def netbios(ip: str) -> str:
    return leggi_netbios(chiedi_udp(ip, 137, struct.pack(">6H", 1, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00" + struct.pack(">HH", 0x21, 1)))


def inverso(ip: str) -> str:
    try:
        recs = dns_leggi(chiedi_udp(ip, 5353, dns_domanda(".".join(reversed(ip.split("."))) + ".in-addr.arpa")))
    except (struct.error, IndexError):
        return ""
    return next((v.removesuffix(".").removesuffix(".local") for _, t, v in recs if t == 12 and v and v.rstrip(".").endswith(".local")), "")


def nome_certificato(testo: str) -> str:
    """Il primo nome utile nell'uscita di openssl x509: nomi alternativi, poi CN. Un'etichetta sola o un nome di fabbrica non valgono."""
    nomi = re.findall(r"DNS:([^\s,]+)", testo) + re.findall(r"CN ?= ?([^\s,/]+)", testo)
    for n in nomi:
        prima, _, resto = n.lower().partition(".")
        if resto and prima not in GENERICI and re.fullmatch(r"[a-z0-9-]*[a-z][a-z0-9-]*", prima) and resto != "local":
            return n.split(".")[0]
    return ""


def certificato(ip: str) -> str:
    c = ssl.create_default_context()
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE   # si legge solo il nome scritto, non ci si fida di niente
    for porta in PORTE_TLS:
        try:
            with socket.create_connection((ip, porta), timeout=1.5) as s, c.wrap_socket(s) as t:
                der = t.getpeercert(True)
            r = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-ext", "subjectAltName"], input=der, capture_output=True, timeout=5)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        if n := nome_certificato(r.stdout.decode("utf-8", "replace")):
            return n
    return ""


def cerca(ips: list[str]) -> dict[str, dict]:
    """{ip: {"inverso", "netbios", "certificato"}} solo con quello che si e' trovato."""
    def uno(ip: str) -> dict:
        return {k: n for k, f in (("inverso", inverso), ("netbios", netbios), ("certificato", certificato)) if (n := f(ip))}
    with ThreadPoolExecutor(16) as ex:
        return {ip: v for ip, v in zip(ips, ex.map(uno, ips)) if v}


def upnp() -> dict[str, str]:
    """{mac: nome} di chi risponde a UPnP nella rete della macchina."""
    arp = tabella_arp()
    return {arp[ip]: v["friendlyName"] for ip, v in ascolta_ssdp(4).items() if v.get("friendlyName") and ip in arp}


if __name__ == "__main__":
    print(json.dumps({"indirizzi": cerca(sys.argv[1:]), "upnp": upnp()}, ensure_ascii=False, indent=1))
