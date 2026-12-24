"""Zyxel XGS/GS (interfaccia web con login RSA): modello, porte su/giu' e velocita', VLAN e PVID."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drivers import ErroreDriver, piano_porta   # noqa: E402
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
    vlan = [{"id": q[0], "nome": "", "porte": [i + 1 for i in range(n) if int(q[1], 16) >> i & 1], "tagged": [i + 1 for i in range(n) if int(q[2], 16) >> i & 1]}
            for q in vl.get("qvlans") or []]
    return {"info": {"modello": sis.get("model_name"), "firmware": sis.get("sys_fmw_ver"), "nome": sis.get("sys_dev_name"), "mac": sis.get("sys_MAC")},
            "porte": porte, "vlan": vlan, "vlan_per_porta": True, "scrive_vlan": True}


def _maschera(porte) -> str:
    return "0x%x" % sum(1 << (p - 1) for p in porte)


def imposta_porta(ip: str, cred: dict, porta: int, pvid: int, tagged: list) -> dict:
    """VLAN senza tag (pvid) e con tag di una porta. Non c'e' un ripristino automatico: lo stato di prima torna nel risultato."""
    z = Zyxel(f"http://{ip}", cred["password"])
    try:
        z.accedi()
    except (RuntimeError, OSError) as e:
        raise ErroreDriver(str(e)) from e
    try:
        n = int(z._get("home_systemData")["data"]["max_port"])
        if not 1 <= porta <= n:
            raise ErroreDriver(f"questo switch ha le porte da 1 a {n}")
        d = z._get("vlan_vlanList")["data"]
        prima = {"pvid": {i + 1: d["pvids"][i] for i in range(n)}, "vlan": {q[0]: [int(q[1], 16), int(q[2], 16)] for q in d["qvlans"]}}
        vlan = {q[0]: {"porte": {i + 1 for i in range(n) if int(q[1], 16) >> i & 1}, "tagged": {i + 1 for i in range(n) if int(q[2], 16) >> i & 1}} for q in d["qvlans"]}
        cambiate, nuovi_pvid = piano_porta(vlan, prima["pvid"], porta, pvid, tagged)
        aggiunte = {v: c for v, c in cambiate.items() if porta in c["porte"]}   # prima si entra nelle VLAN nuove, poi si cambia il PVID, poi si esce dalle vecchie
        tolte = {v: c for v, c in cambiate.items() if v not in aggiunte}
        def set_vlan(v, c):
            z._post("vlan_vlanAddMod", f"_ds=1&vid={v}&lplist={_maschera(c['porte'])}&tpbmp={_maschera(c['tagged'])}&xsrfToken={z.tok}&_de=1")
        for v, c in aggiunte.items():
            set_vlan(v, c)
        if nuovi_pvid:
            pv = {**prima["pvid"], **nuovi_pvid}
            z._post("vlan_vlanPvid", "_ds=1&" + "&".join(f"pvids{i - 1}={pv[i]}" for i in range(1, n + 1)) + f"&xsrfToken={z.tok}&_de=1")
        for v, c in tolte.items():
            set_vlan(v, c)
        for _ in range(8):   # lo switch puo' impiegare qualche secondo a mostrare la modifica
            dopo = z._get("vlan_vlanList")["data"]
            if dopo["pvids"][porta - 1] == pvid and any(q[0] == pvid and int(q[1], 16) >> (porta - 1) & 1 for q in dopo["qvlans"]):
                break
            time.sleep(1)
        else:
            raise ErroreDriver("lo switch ha risposto ok ma la modifica non risulta: non la considero applicata")
        return {"prima": prima}
    except (OSError, ValueError, KeyError) as e:
        raise ErroreDriver(f"{type(e).__name__}: {e}") from e
    finally:
        z.esci()
