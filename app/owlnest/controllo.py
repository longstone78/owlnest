"""Fase 4: profili di accesso (orari senza Internet, protezione AdGuard) e installazione di nuovi AP.

Gli orari li applica owlnest stesso: ogni 30 s calcola chi è "in pausa" e lo aggiunge all'alias
owlnest_bloccati insieme ai blocchi manuali. Se owlnest è fermo l'alias resta com'era.
"""
from __future__ import annotations

import re
import shlex
from datetime import datetime

from . import config
from .azioni import ErroreAzione

GIORNI = ("lun", "mar", "mer", "gio", "ven", "sab", "dom")
ORA_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
SERVIZIO_RE = re.compile(r"^[a-z0-9_]{1,40}$")
NOME_ADGUARD = config.ident() + " {mac}"


def _minuti(hhmm: str) -> int:
    m = ORA_RE.match(hhmm or "")
    if not m:
        raise ErroreAzione(f"Ora non valida: {hhmm!r} (formato HH:MM)")
    return int(m[1]) * 60 + int(m[2])


def valida_orari(regole: list) -> list[dict]:
    """Periodi SENZA Internet: [{"giorni": [0..6] (0 = lunedì), "da": "HH:MM", "a": "HH:MM"}].

    Se "da" è dopo "a" il periodo passa la mezzanotte (es. 21:30 → 07:00) e vale dal giorno indicato.
    "da" uguale ad "a" vuol dire tutto il giorno.
    """
    if not isinstance(regole, list) or len(regole) > 14:
        raise ErroreAzione("Al massimo 14 fasce orarie")
    out = []
    for r in regole:
        giorni = sorted({int(g) for g in (r.get("giorni") or [])} if isinstance(r, dict) else set())
        if not giorni or any(g < 0 or g > 6 for g in giorni):
            raise ErroreAzione("Ogni fascia oraria deve avere almeno un giorno")
        _minuti(r.get("da")), _minuti(r.get("a"))
        out.append({"giorni": giorni, "da": r["da"], "a": r["a"]})
    return out


def valida_servizi(servizi: list, noti: set[str] | None = None) -> list[str]:
    if not isinstance(servizi, list) or len(servizi) > 150:
        raise ErroreAzione("Elenco servizi non valido")
    out = sorted({str(s) for s in servizi})
    for s in out:
        if not SERVIZIO_RE.match(s) or (noti is not None and s not in noti):
            raise ErroreAzione(f"Servizio sconosciuto: {s}")
    return out


def in_pausa(regole: list[dict], adesso: datetime) -> bool:
    """True se adesso cade in un periodo senza Internet."""
    t = adesso.hour * 60 + adesso.minute
    g = adesso.weekday()
    for r in regole:
        da, a = _minuti(r["da"]), _minuti(r["a"])
        giorni = set(r["giorni"])
        if da == a:
            if g in giorni:
                return True
        elif da < a:
            if g in giorni and da <= t < a:
                return True
        else:  # passa la mezzanotte
            if (g in giorni and t >= da) or ((g - 1) % 7 in giorni and t < a):
                return True
    return False


def descrivi_orari(regole: list[dict]) -> str:
    def giorni(gg):
        gg = sorted(gg)
        if gg == list(range(7)):
            return "tutti i giorni"
        if gg == list(range(5)):
            return "lun-ven"
        if gg == [5, 6]:
            return "sab-dom"
        return ", ".join(GIORNI[x] for x in gg)
    return "; ".join(f"{giorni(r['giorni'])} {r['da']}-{r['a']}" for r in regole)


def client_adguard(mac: str, ip: str, protezione: bool, servizi: list[str]) -> dict:
    """Client persistente di AdGuard Home per un dispositivo (riconosciuto dal suo IP)."""
    d = {
        "name": NOME_ADGUARD.format(mac=mac), "ids": [ip], "tags": [],
        "use_global_settings": not protezione,
        "filtering_enabled": True, "parental_enabled": protezione, "safebrowsing_enabled": protezione,
        "safe_search": {"enabled": protezione, **{k: protezione for k in
                        ("bing", "duckduckgo", "ecosia", "google", "pixabay", "yandex", "youtube")}},
        "use_global_blocked_services": not servizi, "blocked_services": servizi,
        "upstreams": [], "ignore_querylog": False, "ignore_statistics": False,
    }
    return d


def uguali_adguard(attuale: dict, voluto: dict) -> bool:
    chiavi = ("ids", "use_global_settings", "filtering_enabled", "parental_enabled", "safebrowsing_enabled",
              "use_global_blocked_services")
    if any(attuale.get(k) != voluto[k] for k in chiavi):
        return False
    if sorted(attuale.get("blocked_services") or []) != sorted(voluto["blocked_services"]):
        return False
    return bool((attuale.get("safe_search") or {}).get("enabled")) == voluto["safe_search"]["enabled"]


def script_installa_ap(*, url_hub: str, token: str, acl_json: str, hub_user: str, hub_password: str,
                       openwisp_url: str, shared_secret: str, ca_pem: str, rebind: str = "",
                       firmware_sh: str = "") -> str:
    """Script da lanciare su un OpenWrt nuovo: agente OpenWISP + utente rpcd per owlnest, poi avvisa owlnest."""
    q = shlex.quote
    rebind_cmd = (f"uci -q del_list dhcp.@dnsmasq[0].rebind_domain={q(rebind)} || true\n"
                  f"uci add_list dhcp.@dnsmasq[0].rebind_domain={q(rebind)}\n"
                  "uci commit dhcp\n/etc/init.d/dnsmasq reload\n") if rebind else ""
    return config.adatta(f"""#!/bin/sh
# owlnest: prepara questo OpenWrt come access point gestito (generato per un solo uso).
set -e
echo "owlnest: installo l'agente OpenWISP…"
if command -v apk >/dev/null; then apk update >/dev/null && apk add openwisp-config openwisp-monitoring >/dev/null
else opkg update >/dev/null && opkg install openwisp-config openwisp-monitoring >/dev/null; fi
{rebind_cmd}mkdir -p /etc/openwisp
cat > /etc/openwisp/ca.pem <<'OWLNEST_CA'
{ca_pem.strip()}
OWLNEST_CA
grep -qx /etc/openwisp/ca.pem /etc/sysupgrade.conf || echo /etc/openwisp/ca.pem >> /etc/sysupgrade.conf
uci set openwisp.http.url={q(openwisp_url)}
uci set openwisp.http.verify_ssl='1'
uci set openwisp.http.cacert='/etc/openwisp/ca.pem'
uci set openwisp.http.shared_secret={q(shared_secret)}
uci set openwisp.http.management_interface='lan'
uci -q get openwisp.http.tags >/dev/null || uci set openwisp.http.tags='owlnest'
uci commit openwisp
/etc/init.d/openwisp-config restart

echo "owlnest: creo l'utente di servizio per il pannello…"
cat > /usr/share/rpcd/acl.d/owlnest.json <<'OWLNEST_ACL'
{acl_json.strip()}
OWLNEST_ACL
for s in $(uci -q show rpcd | sed -n "s/^rpcd\\.\\([^.]*\\)\\.username='{hub_user}'$/\\1/p"); do uci delete rpcd.$s; done
S=$(uci add rpcd login)
uci set rpcd.$S.username={q(hub_user)}
uci set rpcd.$S.password="$(uhttpd -m {q(hub_password)})"
for g in read act vlan; do uci add_list rpcd.$S.read="owlnest-$g"; uci add_list rpcd.$S.write="owlnest-$g"; done
uci commit rpcd
grep -qx /usr/share/rpcd/acl.d/owlnest.json /etc/sysupgrade.conf || echo /usr/share/rpcd/acl.d/owlnest.json >> /etc/sysupgrade.conf
mkdir -p /etc/owlnest
cat > /etc/owlnest/firmware.sh <<'OWLNEST_FW'
{firmware_sh.strip()}
OWLNEST_FW
chmod 755 /etc/owlnest/firmware.sh
grep -qx /etc/owlnest/firmware.sh /etc/sysupgrade.conf || echo /etc/owlnest/firmware.sh >> /etc/sysupgrade.conf
/etc/init.d/rpcd restart

IP=$(ubus call network.interface.lan status | jsonfilter -e '@["ipv4-address"][0].address')
NOME=$(uci get system.@system[0].hostname)
wget -q -O - --ca-certificate=/etc/openwisp/ca.pem --post-data "nome=$NOME&ip=$IP" {q(url_hub + '/ap/registrato/' + token)}
echo
echo "owlnest: fatto. L'access point $NOME ($IP) compare nel pannello entro pochi secondi."
""")
