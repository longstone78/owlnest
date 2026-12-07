"""Settings read from the environment (.env). Every value that depends on your network lives here.

Required: OPNSENSE_URL, OPNSENSE_KEY, OPNSENSE_SECRET, OWLNEST_ADMIN_HASH, OWLNEST_TOTP_SECRET,
UBUS_HUB_USER, UBUS_HUB_PASSWORD. Everything else is optional or has a default derived from the URLs.
See .env.example for the full list with comments.
"""
from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit


def _host(url: str) -> str:
    return urlsplit(url).hostname or ""


def ident() -> str:
    """Name of the objects owlnest creates on OPNsense, OpenWrt and OpenWISP (alias, rule and certificate
    descriptions, AdGuard clients, rpcd ACL groups, /etc/<id> on the access points, OpenWISP group).
    Leave the default unless you move an existing install that used another name; change it before
    the first setup, never afterwards. openwisp/setup_openwisp.py always uses the default."""
    v = os.environ.get("OWLNEST_ID", "owlnest").strip()
    if not v or not all(ch.isalnum() or ch == "-" for ch in v):
        raise ValueError("OWLNEST_ID: letters, digits and '-' only")
    return v


def ident_var() -> str:
    """ident() usable in UCI section names and template variables (no '-')."""
    return ident().replace("-", "")


def adatta(testo: str) -> str:
    """Puts ident() in the ACL and in the access point install script, which are written with 'owlnest'."""
    return testo if ident() == "owlnest" else testo.replace("owlnest", ident())


def home() -> Path:
    """Folder with aps.json, the CA file and data/ (database)."""
    return Path(os.environ.get("OWLNEST_HOME", "/opt/owlnest"))


def conf_ap() -> Path:
    return Path(os.environ.get("OWLNEST_CONF", str(home() / "aps.json")))


def db() -> str:
    return os.environ.get("OWLNEST_DB", str(home() / "data" / "owlnest.db"))


def ca_casa() -> str:
    """CA that signs the certificates of OpenWISP and of the access points (and possibly OPNsense)."""
    return os.environ.get("OWLNEST_CA", os.environ.get("OPENWISP_CA", str(home() / "ca.pem")))


def opnsense_ca() -> str | bool:
    """File to verify the OPNsense GUI certificate; "system" = the OS trust store."""
    v = os.environ.get("OPNSENSE_CA", "")
    return True if v in ("", "system") else v


def url_pubblico() -> str:
    """Address at which people and access points reach owlnest, e.g. https://owlnest.home.arpa"""
    return os.environ.get("OWLNEST_URL", os.environ.get("OWLNEST_URL_AP", "https://owlnest.home.arpa")).rstrip("/")


def url_per_ap() -> str:
    """Address used by new access points to download the install script (may be an IP)."""
    return os.environ.get("OWLNEST_URL_AP", url_pubblico()).rstrip("/")


def sonda_se_stesso() -> tuple[str, int, str]:
    """(host, port, SNI) to check owlnest's own certificate. In Docker the proxy is the `caddy` service."""
    u = urlsplit(url_pubblico())
    return os.environ.get("OWLNEST_TLS_PROBE_HOST", u.hostname or "127.0.0.1"), u.port or 443, u.hostname or ""


def dns_prova() -> str:
    """Name that must still resolve after every OPNsense change (safety net). Default: the OPNsense host."""
    return os.environ.get("OWLNEST_DNS_CHECK", _host(os.environ.get("OPNSENSE_URL", "")) or "opnsense.home.arpa")


def openwisp_agent_url() -> str:
    """URL the OpenWISP agent on the access points talks to (the dashboard/controller)."""
    return os.environ.get("OPENWISP_AGENT_URL", os.environ.get("OPENWISP_URL", "")).rstrip("/")


def openwisp_dominio_rebind() -> str:
    """Name to allow in dnsmasq rebind protection on the APs (OpenWISP resolves to a private IP)."""
    return _host(openwisp_agent_url())


def ow_gruppo_wifi() -> str:
    """OpenWISP device group whose context holds SSID and password (created by openwisp/setup_openwisp.py)."""
    return os.environ.get("OWLNEST_OW_GROUP", f"{ident()} Wi-Fi")


def ow_template_ospiti() -> str:
    return os.environ.get("OWLNEST_OW_GUEST_TEMPLATE", f"{ident()} Guest")
