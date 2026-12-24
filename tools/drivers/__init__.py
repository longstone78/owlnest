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
from pathlib import Path


class ErroreDriver(Exception):
    """Il motivo, in parole che l'utente capisce, per cui il driver non e' entrato o non ha letto."""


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
