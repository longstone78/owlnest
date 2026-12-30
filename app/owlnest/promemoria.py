"""Password degli apparati scritte dall'utente per non doverle ricordare: owlnest non le usa per entrare da nessuna parte.

Stanno in data/password.json (permessi 600), in chiaro come quelle del .env: chi legge i file dell'host le legge comunque.
"""
import json
import os
import secrets
from pathlib import Path

LIMITI = {"nome": 63, "indirizzo": 100, "utente": 64, "password": 256, "nota": 200}
MAX_VOCI = 200


def leggi(p: Path) -> list[dict]:
    """[] solo se il file non c'e': un file illeggibile solleva OSError o ValueError, cosi' nessuno ci scrive sopra."""
    try:
        v = json.loads(p.read_text())
    except FileNotFoundError:
        return []
    if not isinstance(v, list):
        raise ValueError("formato inatteso")
    return v


def _scrivi(p: Path, voci: list[dict]) -> None:
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(voci, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)   # tutto o niente: queste password possono non essere scritte altrove


def pulisci(dati: dict) -> dict:
    """La voce da salvare; solleva ValueError con il motivo. La password resta com'e', spazi compresi."""
    voce = {k: str(dati.get(k) or "") for k in LIMITI}
    for k in voce:
        if k != "password":
            voce[k] = " ".join(voce[k].split())
        if len(voce[k]) > LIMITI[k] or not voce[k].isprintable():
            raise ValueError(f"{k}: troppo lungo o con caratteri non ammessi")
    if not voce["nome"] or not voce["password"]:
        raise ValueError("servono il nome dell'apparato e la password")
    return voce


def salva(p: Path, voce: dict, vid: str = "") -> str:
    """Aggiunge la voce, o sostituisce quella con l'id indicato (KeyError se non c'e' piu')."""
    voci = leggi(p)
    if vid:
        if not any(v["id"] == vid for v in voci):
            raise KeyError(vid)
        voci = [{"id": vid, **voce} if v["id"] == vid else v for v in voci]
    else:
        if len(voci) >= MAX_VOCI:
            raise ValueError("troppe password salvate")
        vid = secrets.token_hex(6)
        voci.append({"id": vid, **voce})
    _scrivi(p, voci)
    return vid


def elimina(p: Path, vid: str) -> str:
    """Toglie la voce e ne ritorna il nome (KeyError se non c'e')."""
    voci = leggi(p)
    nome = next((v["nome"] for v in voci if v["id"] == vid), None)
    if nome is None:
        raise KeyError(vid)
    _scrivi(p, [v for v in voci if v["id"] != vid])
    return nome
