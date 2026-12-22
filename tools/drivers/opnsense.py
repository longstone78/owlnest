"""OPNsense (API REST): versione, interfacce (stato, VLAN) e tabella ARP. Utente = chiave API, password = segreto API."""
import base64
import json
import ssl
import urllib.error
import urllib.request

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drivers import ErroreDriver   # noqa: E402

MANIFEST = {"nome": "opnsense", "descrizione": "Firewall OPNsense (API)", "riconosci": r"opnsense", "credenziali": ["utente", "password"]}


def leggi(ip: str, cred: dict) -> dict:
    auth = "Basic " + base64.b64encode(f"{cred['utente']}:{cred['password']}".encode()).decode()
    ctx = ssl._create_unverified_context()   # shortcut: certificato autofirmato non verificato; la chiave API viaggia comunque cifrata

    def get(p: str) -> dict:
        try:
            return json.loads(urllib.request.urlopen(urllib.request.Request(f"https://{ip}/api/{p}", headers={"Authorization": auth}), timeout=15, context=ctx).read())
        except urllib.error.HTTPError as e:
            raise ErroreDriver("chiave o segreto API rifiutati" if e.code in (401, 403) else f"HTTP {e.code} su {p}") from e
        except OSError as e:
            raise ErroreDriver(f"non raggiungibile: {e}") from e

    fw = get("core/firmware/info")
    vlan = [{"id": int(v["tag"]), "nome": v.get("descr") or v.get("vlanif", "")} for v in get("interfaces/vlan_settings/search_item").get("rows", [])]
    info = get("interfaces/overview/interfacesInfo").get("rows", [])
    porte = [{"n": i + 1, "nome": f"{x.get('description') or x.get('identifier')} ({x.get('device')})", "su": x.get("status") in ("up", "associated"),
              "velocita": str(x.get("media") or "")[:20]} for i, x in enumerate(info)]
    arp = [{"ip": a["ip"], "mac": a["mac"], "interfaccia": a.get("intf_description") or a.get("intf", "")} for a in get("diagnostics/interface/search_arp").get("rows", []) if a.get("mac")]
    return {"info": {"modello": fw.get("product_name") or "OPNsense", "firmware": fw.get("product_version") or fw.get("product", {}).get("product_version", "")}, "porte": porte, "vlan": vlan, "arp": arp}
