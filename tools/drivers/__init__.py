"""Driver per gli apparati: ognuno sa entrare in un tipo di dispositivo e restituisce i dati in un formato fisso.

Un driver e' un file .py in questa cartella con:
  MANIFEST = {"nome", "descrizione", "riconosci": <espressione regolare sul testo che descrive l'apparato>,
              "credenziali": [campi richiesti: "utente", "password"]}
  def leggi(ip: str, cred: dict) -> dict      # solleva ErroreDriver("motivo leggibile") se non riesce
Il formato del risultato e' descritto in LEGGIMI.md e controllato da valida(): un driver (scritto a mano,
dalla comunita' o da un LLM) che restituisce altro viene scartato. I driver restano in sola lettura.
"""
import importlib.util
import re
import time
from pathlib import Path


class ErroreDriver(Exception):
    """Il motivo, in parole che l'utente capisce, per cui il driver non e' entrato o non ha letto."""


class SenzaPermesso(ErroreDriver):
    """L'apparato ha respinto la modifica perche' l'utente non ha il permesso: non e' cambiato niente, si puo' riprovare."""


def carica(cartella: Path = Path(__file__).parent) -> list:
    out = []
    for f in sorted(cartella.glob("*.py")):
        if f.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"driver_{f.stem}", f)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        if isinstance(getattr(m, "MANIFEST", None), dict) and callable(getattr(m, "leggi", None)):
            out.append(m)
    return out


def scegli(testo: str, driver: list, nome: str = "") -> object | None:
    """Il driver indicato per nome, oppure il primo il cui "riconosci" corrisponde al testo dell'apparato."""
    for m in driver:
        if nome and m.MANIFEST["nome"] == nome or (not nome and re.search(m.MANIFEST["riconosci"], testo, re.I)):
            return m
    return None


def _testo(v, n=200) -> str:
    return str(v if v is not None else "")[:n]


def valida(r) -> dict:
    """Riporta il risultato di un driver al formato fisso; solleva ErroreDriver se non lo rispetta."""
    if not isinstance(r, dict):
        raise ErroreDriver("il driver non ha restituito un dizionario")
    out = {"info": {k: _testo(v) for k, v in (r.get("info") or {}).items()}}
    try:
        out["porte"] = [{"n": int(p["n"]), "nome": _testo(p.get("nome", p["n"]), 40), "su": bool(p["su"]), "velocita": _testo(p.get("velocita"), 20),
                         **({"pvid": int(p["pvid"])} if p.get("pvid") is not None else {})} for p in r.get("porte") or []]
        out["vlan"] = [{"id": int(v["id"]), "nome": _testo(v.get("nome"), 60), **({"porte": [int(x) for x in v["porte"]]} if v.get("porte") is not None else {}),
                        **({"tagged": [int(x) for x in v["tagged"]]} if v.get("tagged") is not None else {})} for v in r.get("vlan") or []]
        if r.get("vlan_per_porta") is not None:   # False: l'apparato non filtra per VLAN, quindi non c'e' niente da impostare per porta
            out["vlan_per_porta"] = bool(r["vlan_per_porta"])
        out["scrive_vlan"] = bool(r.get("scrive_vlan"))
        out["fdb"] = [{"mac": _testo(e["mac"], 17).lower(), "porta": _testo(e["porta"], 40), "vlan": int(e["vlan"]) if e.get("vlan") else None}
                      for e in r.get("fdb") or [] if re.fullmatch(r"(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}", str(e.get("mac", "")))]
        out["vicini"] = [{"porta": _testo(v.get("porta"), 40), "nome": _testo(v.get("nome"), 80), "porta_remota": _testo(v.get("porta_remota"), 40)} for v in r.get("vicini") or []]
        out["arp"] = [{"ip": _testo(v["ip"], 45), "mac": _testo(v["mac"], 17).lower(), "interfaccia": _testo(v.get("interfaccia"), 40)} for v in r.get("arp") or []]
    except (KeyError, TypeError, ValueError) as e:
        raise ErroreDriver(f"formato non valido: {type(e).__name__} {e}") from e
    return out


def esegui(m, ip: str, cred: dict) -> dict:
    """{"ok": True, "driver": nome, "dati": {...}} oppure {"ok": False, "errore": "..."}."""
    mancanti = [c for c in m.MANIFEST.get("credenziali", []) if not cred.get(c)]
    if mancanti:
        return {"ok": False, "errore": f"mancano: {', '.join(mancanti)}"}
    try:
        return {"ok": True, "driver": m.MANIFEST["nome"], "dati": valida(m.leggi(ip, cred))}
    except ErroreDriver as e:
        return {"ok": False, "errore": str(e)[:160]}
    except Exception as e:   # noqa: BLE001 - un driver che si rompe non ferma la scoperta
        return {"ok": False, "errore": f"{type(e).__name__}: {e}"[:160]}


def piano_porta(vlan: dict, pvid: dict, porta: int, nuovo_pvid: int, tagged: list) -> tuple[dict, dict]:
    """Cosa cambia per dare a una porta una VLAN senza tag (nuovo_pvid) e VLAN con tag (tagged).
    vlan: {vid: {"porte": {..}, "tagged": {..}}}, pvid: {porta: vid}. Ritorna (solo le VLAN che cambiano, i PVID che cambiano).
    Una porta e' sempre membro della VLAN del suo PVID, senza tag; in tutte le altre VLAN che non chiede non c'e'."""
    if not 1 <= nuovo_pvid <= 4094 or not all(1 <= int(t) <= 4094 for t in tagged):
        raise ErroreDriver("le VLAN vanno da 1 a 4094")
    con_tag = {int(t) for t in tagged} - {nuovo_pvid}
    cambiate = {}
    for vid in set(vlan) | {nuovo_pvid} | con_tag:
        v = vlan.get(vid, {"porte": set(), "tagged": set()})
        porte, tag = set(v["porte"]) - {porta}, set(v["tagged"]) - {porta}
        if vid == nuovo_pvid:
            porte.add(porta)
        elif vid in con_tag:
            porte.add(porta)
            tag.add(porta)
        if (porte, tag) != (set(v["porte"]), set(v["tagged"])):
            cambiate[vid] = {"porte": porte, "tagged": tag}
    return cambiate, ({} if pvid.get(porta) == nuovo_pvid else {porta: nuovo_pvid})


VUOTA = {"porte": set(), "tagged": set()}


def _voce(porta: int, vid: int, vlan: dict) -> str:
    v = vlan.get(vid, VUOTA)
    return "assente" if porta not in v["porte"] else "con tag" if porta in v["tagged"] else "senza tag"


def descrivi_porta(porta: int, vlan: dict, pvid: dict) -> str:
    """Le VLAN di una porta in parole: serve a rimetterla a posto a mano se il ripristino non riesce."""
    con_tag = [str(v) for v in sorted(vlan) if _voce(porta, v, vlan) == "con tag"]
    return f"VLAN {pvid.get(porta, '?')} senza tag" + (f" e {', '.join(con_tag)} con tag" if con_tag else "")


def differenze(vlan: dict, pvid: dict, vlan_letta: dict, pvid_letto: dict) -> list:
    """Dove lo stato letto non e' quello atteso, su tutte le porte: [] se coincidono. Una VLAN senza porte vale come una che non c'e'."""
    out = [f"porta {p}: PVID {pvid_letto.get(p, 'assente')} invece di {pvid.get(p, 'assente')}"
           for p in sorted(set(pvid) | set(pvid_letto)) if pvid.get(p) != pvid_letto.get(p)]
    for vid in sorted(set(vlan) | set(vlan_letta)):
        for p in sorted(set(vlan.get(vid, VUOTA)["porte"]) | set(vlan_letta.get(vid, VUOTA)["porte"])):
            atteso, letto = _voce(p, vid, vlan), _voce(p, vid, vlan_letta)
            if atteso != letto:
                out.append(f"porta {p}, VLAN {vid}: {letto} invece di {atteso}")
    return out


def _in_breve(diff: list) -> str:
    return "; ".join(diff[:2]) + (f" (e altre {len(diff) - 2})" if len(diff) > 2 else "")


def _attendi(vlan: dict, pvid: dict, rileggi, attesa: float) -> list | None:
    """Rilegge finche' lo stato e' quello atteso o scade l'attesa. Ritorna le differenze dell'ultima lettura riuscita, None se non ha mai letto."""
    diff, fine = None, time.monotonic() + attesa
    while True:
        try:
            diff = differenze(vlan, pvid, *rileggi())
        except Exception:   # noqa: BLE001 - subito dopo la modifica l'apparato puo' non rispondere: si riprova
            pass
        if diff == [] or time.monotonic() >= fine:
            return diff
        time.sleep(1)


def scrivi_e_verifica(vlan: dict, pvid: dict, porta: int, nuovo_pvid: int, tagged: list, applica, rileggi, attesa: float = 8) -> None:
    """Scrive le VLAN di una porta, rilegge tutto e, se il risultato non e' quello chiesto, rimette lo stato di prima. Per gli apparati senza un ripristino proprio.
    applica(vlan_che_cambiano, pvid_che_cambiano) scrive e solleva ErroreDriver se l'apparato rifiuta; rileggi() -> (vlan, pvid).
    Solleva ErroreDriver dicendo com'e' rimasto l'apparato."""
    cambiate, nuovi = piano_porta(vlan, pvid, porta, nuovo_pvid, tagged)
    if not cambiate and not nuovi:
        return
    errore = None
    try:
        applica(cambiate, nuovi)
    except Exception as e:   # noqa: BLE001 - la risposta puo' perdersi a modifica fatta: decide la rilettura
        errore = e
    diff = _attendi({**vlan, **cambiate}, {**pvid, **nuovi}, rileggi, 0 if isinstance(errore, ErroreDriver) else attesa)
    if diff == []:
        return
    motivo = (str(errore) if isinstance(errore, ErroreDriver) else f"{type(errore).__name__}: {errore}" if errore
              else "l'apparato non risponde piu'" if diff is None else _in_breve(diff))[:90]
    if diff is not None and _attendi(vlan, pvid, rileggi, 0) == []:
        raise ErroreDriver(f"modifica non applicata, le VLAN sono quelle di prima: {motivo}")
    try:
        applica({v: vlan.get(v, VUOTA) for v in cambiate}, {porta: pvid[porta]} if nuovi and porta in pvid else {})
    except Exception:   # noqa: BLE001 - anche qui conta quello che si rilegge
        pass
    if _attendi(vlan, pvid, rileggi, attesa) == []:
        raise ErroreDriver(f"modifica annullata, rimesse le VLAN di prima: {motivo}")
    raise ErroreDriver(f"RIPRISTINO NON RIUSCITO, controlla l'apparato. La porta {porta} aveva {descrivi_porta(porta, vlan, pvid)[:70]}. Motivo: {motivo}")
