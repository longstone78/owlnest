"""OpenWrt (ubus JSON-RPC su uhttpd): modello, porte (carrier e velocita'), VLAN dalla configurazione di rete. Utente di rpcd + password."""
import json
import re
import ssl
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drivers import ErroreDriver   # noqa: E402

MANIFEST = {"nome": "openwrt", "descrizione": "Router e access point OpenWrt (ubus)", "riconosci": r"openwrt|luci", "credenziali": ["utente", "password"]}


def leggi(ip: str, cred: dict) -> dict:
    def ubus(sessione: str, ogg: str, metodo: str, args: dict | None = None):
        corpo = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "call", "params": [sessione, ogg, metodo, args or {}]}).encode()
        r, errore = None, None
        for schema in ("https", "http"):   # molti OpenWrt reindirizzano su https con certificato autofirmato (shortcut: non verificato)
            try:
                r = json.loads(urllib.request.urlopen(urllib.request.Request(f"{schema}://{ip}/ubus", data=corpo, headers={"Content-Type": "application/json"}),
                                                      timeout=10, context=ssl._create_unverified_context() if schema == "https" else None).read())
                break
            except OSError as e:
                errore = e
        if r is None:
            raise ErroreDriver(f"non raggiungibile: {errore}")
        res = r.get("result") or [6]
        if res[0] != 0:
            raise ErroreDriver("utente o password rifiutati" if res[0] == 6 and ogg == "session" else f"ubus {ogg}.{metodo}: codice {res[0]}")
        return res[1] if len(res) > 1 else {}

    sid = ubus("0" * 32, "session", "login", {"username": cred["utente"], "password": cred["password"]})["ubus_rpc_session"]
    board = ubus(sid, "system", "board")
    dev = ubus(sid, "network.device", "status")
    rete = (ubus(sid, "uci", "get", {"config": "network"}).get("values")) or {}
    fisiche = sorted(k for k, v in dev.items() if v.get("devtype") in ("ethernet", "dsa") and "." not in k and not k.startswith(("br-", "wlan", "phy")))
    porte = [{"n": i + 1, "nome": k, "su": bool(dev[k].get("carrier")), "velocita": str(dev[k].get("speed") or "")} for i, k in enumerate(fisiche)]
    vlan = {}
    for v in rete.values():   # eth0.10 / lan1.20 come porte di un ponte, o come dispositivo di un'interfaccia
        for d in [*(v.get("ports") or []), v.get("device") or ""]:
            if (m := re.fullmatch(r"([a-z]+\d*)\.(\d{1,4})", d)):
                vlan.setdefault(int(m.group(2)), {"id": int(m.group(2)), "nome": v.get(".name") or ""})
    return {"info": {"modello": (board.get("model") or ""), "firmware": (board.get("release") or {}).get("description", ""), "nome": board.get("hostname", "")},
            "porte": porte, "vlan": sorted(vlan.values(), key=lambda x: x["id"])}
