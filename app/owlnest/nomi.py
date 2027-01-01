"""Un solo nome per ogni apparato, uguale in tutte le pagine. Funzioni pure, senza rete.

Lo stesso apparato arriva da fonti diverse (configurazione, inventario, DHCP, mappa) con chiavi diverse: MAC, IP, id del nodo.
Qui le chiavi si raccolgono in un apparato solo e il nome si decide una volta:
- access point: il nome scelto nella pagina Wi-Fi/AP, altrimenti quello interno;
- tutti gli altri: nome scelto in owlnest, poi nome dato al dispositivo (OPNsense), poi nome dell'apparato.
  Per le VM il nome visto in rete, se c'e', vale piu' di quello della VM.
"""
import re

_CASUALE = re.compile(r"(?i)[0-9a-f]{12,}|([0-9a-f]{2}[:-]){5}[0-9a-f]{2}")   # UUID, numeri di serie, MAC: non dicono niente a una persona


def _leggibile(n) -> str:
    """Il nome annunciato, ripulito; vuoto se e' solo un codice."""
    n = " ".join(re.sub(r"\s*\[[0-9a-fA-F:]{17}\]$", "", str(n or "")).split())[:63]
    buono = len(n) > 1 and n.isprintable() and re.search(r"[^\W\d_]", n) and not _CASUALE.search(n) and n.lower() != "localhost"
    return n if buono else ""


def annunciato(h: dict) -> str:
    """Il nome con cui un apparato si annuncia, da una voce di scoperta.json: nome host mDNS, poi servizi mDNS, poi UPnP."""
    m = h.get("mdns") or {}
    return next(filter(None, map(_leggibile, [*(m.get("host") or []), *(m.get("nomi") or []), (h.get("ssdp") or {}).get("friendlyName")])), "")


# Dove si e' preso il nome, dal piu' affidabile: (campo del file di ascolta_annunci.py, etichetta da mostrare).
FONTI = (("mdns", "mDNS"), ("inverso", "mDNS"), ("dhcp", "DHCP"), ("upnp", "UPnP"), ("netbios", "NetBIOS"), ("istanze", "mDNS"), ("certificato", "certificato HTTPS"))


def _dal_file(v: dict) -> tuple[str, str]:
    for campo, etichetta in FONTI:
        valori = v.get(campo) or []
        for n in [valori] if isinstance(valori, str) else valori:
            if n := _leggibile(n):
                return n, etichetta
    return "", ""


def annunci(scoperta: dict | None, ascolti: list[dict | None]) -> dict[str, tuple[str, str]]:
    """{mac: (nome annunciato, da dove viene)}. ascolti: i file di tools/ascolta_annunci.py; valgono piu' della scoperta, il piu' recente per primo."""
    out = {_mac(h.get("mac")): (n, "scoperta") for h in ((scoperta or {}).get("host") or {}).values() if h.get("mac") and (n := annunciato(h))}
    voci = [(v.get("visto") or 0, _mac(m), v) for f in ascolti for m, v in (f or {}).items()]
    for _, m, v in sorted(voci, key=lambda x: x[0]):
        if (n := _dal_file(v))[0]:
            out[m] = n
    return out


def _mac(v) -> str:
    return (v or "").strip().lower()


def apparati(disp: list[dict], aps: dict[str, dict], porte: dict | None, inventario: dict | None) -> dict[str, dict]:
    """{chiave: apparato} per access point, switch, host e VM; ogni chiave (MAC, IP, id del nodo) porta allo stesso apparato.

    apparato: {"tipo": "ap"|"switch"|"host"|"vm", "nome": nome interno, "chiavi": [la prima e' quella con cui si salva il nome]}
    """
    per_ip: dict[str, list[dict]] = {}
    for x in disp:
        if x.get("ip"):
            per_ip.setdefault(x["ip"], []).append(x)
    indice: dict[str, dict] = {}

    def aggiungi(tipo: str, nome: str, macs: list[str], altre: list[str]) -> None:
        chiavi = [k for k in dict.fromkeys([*macs, *altre]) if k and k not in indice]
        a = {"tipo": tipo, "nome": nome, "chiavi": chiavi}
        indice.update(dict.fromkeys(chiavi, a))

    def macs_di(ip: str) -> list[str]:
        tutti = per_ip.get(ip) or []
        attivi = [x for x in tutti if x.get("online")]   # un vecchio dispositivo spento puo' avere avuto lo stesso indirizzo
        scelti = attivi or tutti
        return [_mac(scelti[0]["mac"])] if len(scelti) == 1 else []

    for n, a in aps.items():
        ip = a.get("ip") or ""
        aggiungi("ap", n, macs_di(ip), [ip, f"ap:{n}".lower()])
    for n, v in ((porte or {}).get("switch") or {}).items():
        ip = v.get("ip") or ""
        aggiungi("switch", n, macs_di(ip), [ip, f"sw:{n}".lower()])
    hosts = (inventario or {}).get("host") or []
    for h in hosts:
        ip = h.get("ip") or ""
        aggiungi("host", h["nome"], macs_di(ip), [ip, f"h:{h['id']}".lower()])
    for h in hosts:
        for g in h.get("guest") or []:
            nic = g.get("nic") or [{}]
            macs = [_mac(x.get("mac")) for x in nic]
            if g.get("nome") in aps or any(m in indice for m in macs if m):
                continue   # una VM che e' un access point o a sua volta un host: ha gia' il suo nome
            aggiungi("vm", g.get("nome") or "?", macs, [f"g:{h['id']}:{g.get('id')}:{i}".lower() for i in range(len(nic))])
    return indice


def _nome(a: dict, di_rete: dict[str, str], nomi_ap: dict[str, str], nomi: dict[str, str], vista: dict[str, str]) -> str:
    if a["tipo"] == "ap":
        return nomi_ap.get(a["nome"]) or a["nome"]
    fonti = [vista, nomi, di_rete] if a["tipo"] == "vm" else [vista, nomi]
    return next((f[k] for f in fonti for k in a["chiavi"] if f.get(k)), a["nome"])


def senza_nome(x: dict) -> bool:
    """Il dispositivo non ha un nome suo: quello mostrato e' solo un ripiego (produttore, indirizzo o MAC)."""
    return x.get("nome_rete", x["nome"]) in ("", x["mac"], x.get("ip"), x.get("produttore"))


def applica(disp: list[dict], indice: dict[str, dict], nomi_ap: dict[str, str], nomi: dict[str, str], vista: dict[str, str]) -> None:
    """Mette in ogni dispositivo il nome da mostrare; quello visto in rete resta in "nome_rete"."""
    di_rete = {x["mac"]: x["nome"] for x in disp if not senza_nome(x)}
    for x in disp:
        a = indice.get(x["mac"])
        x["nome_rete"] = x["nome"]
        x["nome"] = _nome(a, di_rete, nomi_ap, nomi, vista) if a else vista.get(x["mac"]) or nomi.get(x["mac"]) or x["nome"]


def applica_mappa(nodi: list[dict], disp: list[dict], indice: dict[str, dict], nomi_ap: dict[str, str], nomi: dict[str, str],
                  vista: dict[str, str]) -> None:
    """Stessi nomi sui nodi della mappa. disp: gia' passati da applica(). "chiave" e' cio' che /api/nome-vista riceve."""
    per_mac = {x["mac"]: x for x in disp}
    di_rete = {x["mac"]: x["nome_rete"] for x in disp if not senza_nome(x)}
    for n in nodi:
        if n["tipo"] == "internet":
            continue
        mac, ip = _mac(n.get("mac")), n.get("ip") or ""
        a = indice.get(n["id"].lower()) or indice.get(mac) or (indice.get(ip) if ip else None)
        if a:
            n["chiave"], nome = a["chiavi"][0], _nome(a, di_rete, nomi_ap, nomi, vista)
        else:
            d = per_mac.get(mac)
            if not d and not mac and ip:   # nodo noto solo per indirizzo: se un solo dispositivo ce l'ha, e' lui
                stessi = [x for x in disp if x.get("ip") == ip]
                d = stessi[0] if len(stessi) == 1 else None
            n["chiave"] = d["mac"] if d else mac or ip or n["id"].lower()
            nome = d["nome"] if d else vista.get(n["chiave"]) or n["nome"]
        if annuncio := (per_mac.get(mac) or per_mac.get(n["chiave"]) or {}).get("nome_annunciato"):
            n["nome_annunciato"] = annuncio
        if nome != n["nome"]:
            n["nome_originale"], n["nome"] = n["nome"], nome
