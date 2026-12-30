"""Zyxel XGS/GS (interfaccia web con login RSA): modello, porte su/giu' e velocita', VLAN e PVID."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drivers import ErroreDriver, scrivi_e_verifica   # noqa: E402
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
    """VLAN senza tag (pvid) e con tag di una porta. Lo switch non ha un ripristino suo: se la rilettura non conferma si riscrive lo stato di prima (scrivi_e_verifica)."""
    z = Zyxel(f"http://{ip}", cred["password"])
    try:
        z.accedi()
    except (RuntimeError, OSError) as e:
        raise ErroreDriver(str(e)) from e
    try:
        n = int(z._get("home_systemData")["data"]["max_port"])
        if not 1 <= porta <= n:
            raise ErroreDriver(f"questo switch ha le porte da 1 a {n}")
        def leggi_stato():
            r = z._get("vlan_vlanList")
            z.tok = r.get("xsrfToken") or z.tok   # dopo il login il codice lo da' lo switch: con un altro rifiuta ogni modifica
            d = r["data"]
            if any(d.get(f"isTrunk{i}") for i in range(4)):
                raise ErroreDriver("su questo switch ci sono porte unite (LAG): le VLAN vanno cambiate dalla sua pagina")
            altri_pvid[:] = [int(v) for v in d["pvids"][n:]]
            porte = lambda m: {i + 1 for i in range(n) if int(m, 16) >> i & 1}
            return {int(q[0]): {"porte": porte(q[1]), "tagged": porte(q[2])} for q in d["qvlans"]}, {i + 1: int(d["pvids"][i]) for i in range(n)}
        altri_pvid = []   # dopo le porte vengono i 4 gruppi LAG: la pagina dello switch li rimanda sempre
        vlan, pv = leggi_stato()

        def manda(cmd, campi):
            try:
                r = json.loads(z._post(cmd, f"_ds=1&{campi}&xsrfToken={z.tok}&_de=1"))
            except ValueError:   # risposta illeggibile: decide la rilettura
                return
            if r.get("status", "ok") != "ok" or "logout" in r:
                raise ErroreDriver(f"lo switch ha rifiutato la modifica ({r.get('msg') or r.get('status') or 'sessione chiusa'})")

        def applica(cambiate, nuovi_pvid):
            def set_vlan(v, c):
                if not c["porte"] and v != 1:   # la VLAN 1 non si puo' cancellare
                    manda("vlan_vlanDel", f"vid={v}")
                else:
                    manda("vlan_vlanAddMod", f"vid={v}&lplist={_maschera(c['porte'])}&tpbmp={_maschera(c['tagged'])}")
            aggiunte = {v: c for v, c in cambiate.items() if porta in c["porte"]}   # prima si entra nelle VLAN nuove, poi si cambia il PVID, poi si esce dalle vecchie
            for v, c in aggiunte.items():
                set_vlan(v, c)
            if nuovi_pvid:
                tutti = {**pv, **nuovi_pvid}
                manda("vlan_vlanPvid", "&".join(f"pvids{i}={v}" for i, v in enumerate([*(tutti[i] for i in range(1, n + 1)), *altri_pvid])))
            for v, c in cambiate.items():
                if v not in aggiunte:
                    set_vlan(v, c)

        scrivi_e_verifica(vlan, pv, porta, pvid, tagged, applica, leggi_stato)
        return {"prima": {"pvid": pv, "vlan": {v: {"porte": sorted(x["porte"]), "tagged": sorted(x["tagged"])} for v, x in vlan.items()}}}
    except (OSError, ValueError, KeyError, IndexError) as e:
        raise ErroreDriver(f"{type(e).__name__}: {e}") from e
    finally:
        z.esci()
