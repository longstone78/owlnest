"""Zyxel XGS/GS (interfaccia web con login RSA): modello, porte su/giu' e velocita', VLAN e PVID."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drivers import ErroreDriver   # noqa: E402
from sonda_porte import Zyxel      # noqa: E402

MANIFEST = {"nome": "zyxel-xgs", "descrizione": "Switch Zyxel XGS1250 e simili (web)", "riconosci": r"zyxel|xgs\d|gs1900", "credenziali": ["password"]}


def leggi(ip: str, cred: dict) -> dict:
    z = Zyxel(f"http://{ip}", cred["password"])
    try:
        z.accedi()
    except RuntimeError as e:
        raise ErroreDriver(str(e)) from e
    except OSError as e:
        raise ErroreDriver(f"non raggiungibile: {e}") from e
    try:
        sis = z._get("home_systemData")["data"]
        link = z._get("home_linkData")["data"]
        vl = z._get("vlan_vlanList")["data"]
    finally:
        z.esci()
    n = int(sis.get("max_port", 0))
    pvid = vl.get("pvids") or []
    porte = [{"n": i + 1, "nome": str(i + 1), "su": link["portstatus"][i] == "Up", "velocita": link["speed"][i] if link["portstatus"][i] == "Up" else "",
              **({"pvid": pvid[i]} if i < len(pvid) else {})} for i in range(n)]
    vlan = [{"id": q[0], "nome": "", "porte": [i + 1 for i in range(n) if int(q[1], 16) >> i & 1]} for q in vl.get("qvlans") or []]
    return {"info": {"modello": sis.get("model_name"), "firmware": sis.get("sys_fmw_ver"), "nome": sis.get("sys_dev_name"), "mac": sis.get("sys_MAC")},
            "porte": porte, "vlan": vlan}
