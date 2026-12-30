"""OpenWrt (ubus JSON-RPC su uhttpd): modello, porte (carrier e velocita'), VLAN dalla configurazione di rete. Utente di rpcd + password."""
import json
import re
import ssl
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drivers import ErroreDriver, SenzaPermesso, _in_breve, descrivi_porta, differenze, piano_porta   # noqa: E402

MANIFEST = {"nome": "openwrt", "descrizione": "Router e access point OpenWrt (ubus)", "riconosci": r"openwrt|luci", "credenziali": ["utente", "password"]}
PRIMA_VOLTA = "Questo apparato non usa ancora le VLAN: alla prima modifica si attivano e la sua gestione passa sulla VLAN 1. Se non risponde piu', torna da solo a prima."
ROLLBACK = 30   # secondi dopo i quali l'AP annulla da solo una modifica non confermata


def _ubus_di(ip: str):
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

    return ubus


def _entra(ubus, cred: dict) -> str:
    return ubus("0" * 32, "session", "login", {"username": cred["utente"], "password": cred["password"]})["ubus_rpc_session"]


def _modello_vlan(rete: dict, dev: dict) -> dict:
    """Porte numerate come nel ponte br-lan e VLAN per porta dalle sezioni bridge-vlan. Senza sezioni il ponte non filtra: tutto sulla VLAN 1 senza tag."""
    br = next((v for v in rete.values() if v.get(".type") == "device" and v.get("type") == "bridge" and v.get("name") == "br-lan"), None)
    sottodisp = sorted(v.get("name", "") for v in rete.values() if v.get(".type") == "device" and "." in (v.get("name") or "") and not v["name"].startswith("br-lan."))
    sottodisp += sorted(p for v in rete.values() if v.get(".type") == "device" for p in v.get("ports") or [] if re.search(r"\.\d+$", p))
    nomi = [p for p in (br or {}).get("ports") or [] if p in dev] or sorted(k for k, v in dev.items() if v.get("devtype") in ("ethernet", "dsa") and "." not in k and not k.startswith(("br-", "wlan", "phy")))
    vlan, pvid = {}, {}
    for v in (x for x in rete.values() if x.get(".type") == "bridge-vlan" and x.get("device") == "br-lan"):
        for p in v.get("ports") or []:
            nome, _, flag = p.partition(":")
            if nome in nomi:
                m = vlan.setdefault(int(v["vlan"]), {"porte": set(), "tagged": set()})
                m["porte"].add(nomi.index(nome) + 1)
                if "t" in flag:
                    m["tagged"].add(nomi.index(nome) + 1)
                if "*" in flag:
                    pvid[nomi.index(nome) + 1] = int(v["vlan"])
    filtra = bool(vlan)
    if not filtra:
        vlan, pvid = {1: {"porte": set(range(1, len(nomi) + 1)), "tagged": set()}}, {i: 1 for i in range(1, len(nomi) + 1)}
    motivo = "" if br and not sottodisp else ("manca il ponte br-lan" if not br else "ci sono VLAN fatte con sottointerfacce (" + ", ".join(sottodisp[:3]) + "): vanno cambiate a mano")
    return {"nomi": nomi, "vlan": vlan, "pvid": pvid, "filtra": filtra, "motivo": motivo, "br": br,
            "gestione": {k: v["device"] for k, v in rete.items() if v.get(".type") == "interface" and re.fullmatch(r"br-lan(\.\d+)?", str(v.get("device")))}}


def leggi(ip: str, cred: dict) -> dict:
    ubus = _ubus_di(ip)
    sid = _entra(ubus, cred)
    board = ubus(sid, "system", "board")
    dev = ubus(sid, "network.device", "status")
    rete = (ubus(sid, "uci", "get", {"config": "network"}).get("values")) or {}
    m = _modello_vlan(rete, dev)
    porte = [{"n": i + 1, "nome": k, "su": bool(dev[k].get("carrier")), "velocita": str(dev[k].get("speed") or ""), "pvid": m["pvid"].get(i + 1, 1)} for i, k in enumerate(m["nomi"])]
    vlan = {v: {"id": v, "nome": "", "porte": sorted(x["porte"]), "tagged": sorted(x["tagged"])} for v, x in m["vlan"].items()}
    for v in rete.values():   # VLAN fatte con sottointerfacce (eth0.10, lan1.20): si vedono ma non si cambiano da qui
        for d in [*(v.get("ports") or []), v.get("device") or ""]:
            if (mm := re.fullmatch(r"([a-z]+\d*)\.(\d{1,4})", d)):
                vlan.setdefault(int(mm.group(2)), {"id": int(mm.group(2)), "nome": v.get(".name") or ""})
    return {"info": {"modello": (board.get("model") or ""), "firmware": (board.get("release") or {}).get("description", ""), "nome": board.get("hostname", ""),
                     **({"nota_vlan": m["motivo"] or PRIMA_VOLTA} if m["motivo"] or not m["filtra"] else {})},
            "porte": porte, "vlan": sorted(vlan.values(), key=lambda x: x["id"]), "vlan_per_porta": True, "scrive_vlan": not m["motivo"]}


def ha_permesso(ip: str, cred: dict) -> bool:
    """True se l'utente puo' scrivere la rete. La prova resta in attesa nella sua sessione e non viene mai applicata."""
    ubus = _ubus_di(ip)
    try:
        ubus(_entra(ubus, cred), "uci", "add", {"config": "network", "type": "bridge-vlan"})
        return True
    except ErroreDriver as e:
        if str(e).endswith("codice 6"):
            return False
        raise


def imposta_porta(ip: str, cred: dict, porta: int, pvid: int, tagged: list) -> dict:
    """Riscrive le sezioni bridge-vlan di br-lan. Si conferma solo se la rilettura coincide con quello che si e' chiesto; altrimenti l'AP torna da solo a prima (ubus uci apply con rollback).
    Se il ponte non filtrava ancora, le interfacce che stanno su br-lan (la gestione) passano su br-lan.1: con il filtro acceso br-lan da solo non riceve piu' niente."""
    ubus = _ubus_di(ip)
    sid = _entra(ubus, cred)
    dev = ubus(sid, "network.device", "status")
    rete = (ubus(sid, "uci", "get", {"config": "network"}).get("values")) or {}
    m = _modello_vlan(rete, dev)
    if m["motivo"]:
        raise ErroreDriver(m["motivo"])
    if not 1 <= porta <= len(m["nomi"]):
        raise ErroreDriver(f"questo apparato ha le porte da 1 a {len(m['nomi'])}")
    cambiate, nuovi = piano_porta(m["vlan"], m["pvid"], porta, pvid, tagged)
    prima = {"vlan": {v: {"porte": sorted(x["porte"]), "tagged": sorted(x["tagged"])} for v, x in m["vlan"].items()}, "pvid": m["pvid"], "filtrava": m["filtra"]}
    if not cambiate and not nuovi:
        return {"prima": prima}
    stato = {**{v: dict(x) for v, x in m["vlan"].items()}, **cambiate}
    pv = {**m["pvid"], **nuovi}
    gestione = {k: "br-lan.1" if d == "br-lan" and not m["filtra"] else d for k, d in m["gestione"].items()}
    vecchie = {int(v["vlan"]): (k, v) for k, v in rete.items() if v.get(".type") == "bridge-vlan" and v.get("device") == "br-lan"}
    try:   # fino ad apply le modifiche restano in attesa nella sessione: un errore qui non cambia niente sull'AP
        for vid in sorted(set(stato) | set(vecchie)):
            x = stato.get(vid, {"porte": set(), "tagged": set()})
            nome, vecchia = vecchie.get(vid, (None, {}))
            porte = [f"{m['nomi'][p - 1]}:" + ("t" if p in x["tagged"] else "u") + ("*" if pv.get(p) == vid else "") for p in sorted(x["porte"])]
            porte += [p for p in vecchia.get("ports") or [] if p.partition(":")[0] not in m["nomi"]]   # porte che il driver non numera: restano come sono
            if nome:
                ubus(sid, "uci", "delete", {"config": "network", "section": nome})
            if porte:
                altro = {k: v for k, v in vecchia.items() if not k.startswith(".")}
                ubus(sid, "uci", "add", {"config": "network", "type": "bridge-vlan", "values": {**altro, "device": "br-lan", "vlan": str(vid), "ports": porte}})
        for nome, d in gestione.items():
            if d != m["gestione"][nome]:
                ubus(sid, "uci", "set", {"config": "network", "section": nome, "values": {"device": d}})
    except ErroreDriver as e:
        if str(e).endswith("codice 6"):
            raise SenzaPermesso(f"l'utente {cred['utente']} non ha il permesso di cambiare le VLAN e questo apparato non risulta in OpenWISP. Aggiungilo, oppure: ap/permesso-vlan.sh root@{ip}") from e
        raise
    _applica_e_conferma(ubus, sid, cred, dev, m, stato, pv, gestione, porta)
    return {"prima": prima}


def _applica_e_conferma(ubus, sid: str, cred: dict, dev: dict, m: dict, stato: dict, pv: dict, gestione: dict, porta: int) -> None:
    """Applica le modifiche in attesa nella sessione sid e le conferma se la rilettura coincide. Solleva ErroreDriver dicendo com'e' rimasto l'AP."""
    def confronta():
        """(differenze da quello che si e' chiesto, True se la configurazione e' quella di prima)."""
        letto = _modello_vlan((ubus(_entra(ubus, cred), "uci", "get", {"config": "network"}).get("values")) or {}, dev)
        spostate = [f"interfaccia {k}: su {letto['gestione'].get(k, '?')} invece di {d}" for k, d in gestione.items() if letto["gestione"].get(k) != d]
        return (differenze(stato, pv, letto["vlan"], letto["pvid"]) + spostate,
                letto["filtra"] == m["filtra"] and letto["gestione"] == m["gestione"] and not differenze(m["vlan"], m["pvid"], letto["vlan"], letto["pvid"]))

    motivo, errore_apply = "l'AP non e' piu' raggiungibile", ""
    try:
        ubus(sid, "uci", "apply", {"rollback": True, "timeout": ROLLBACK})
    except Exception as e:   # noqa: BLE001 - la rete dell'AP si riavvia e la risposta puo' perdersi: decide la rilettura
        motivo = errore_apply = str(e)
    scadenza = time.monotonic() + ROLLBACK
    while time.monotonic() < scadenza - 3:   # l'AP puo' sparire per qualche secondo mentre applica
        time.sleep(3)
        try:
            diff, _ = confronta()
            if not diff:
                motivo = "l'AP non ha accettato la conferma"
                ubus(sid, "uci", "confirm")   # rpcd accetta la conferma solo dalla sessione che ha fatto apply
                return
            motivo = errore_apply or _in_breve(diff)
        except Exception:   # noqa: BLE001
            continue
        try:
            ubus(sid, "uci", "rollback")   # non serve aspettare i 30 secondi
        except Exception:   # noqa: BLE001 - ci pensa il ripristino automatico
            pass
        break
    fine = scadenza + 15
    while True:   # il messaggio deve dire com'e' davvero l'AP, non come dovrebbe essere
        try:
            diff, come_prima = confronta()
        except Exception:   # noqa: BLE001
            diff, come_prima = None, False
        if come_prima:
            raise ErroreDriver(f"modifica annullata, l'AP e' tornato alle VLAN di prima: {motivo[:90]}")
        if diff == [] and time.monotonic() > scadenza + 5:   # il ripristino non e' scattato: la conferma era arrivata, si era persa la risposta
            return
        if time.monotonic() >= fine:
            raise ErroreDriver(f"RIPRISTINO NON VERIFICATO, controlla l'AP. La porta {porta} aveva {descrivi_porta(porta, m['vlan'], m['pvid'])[:70]}. Motivo: {motivo[:60]}")
        time.sleep(3)
