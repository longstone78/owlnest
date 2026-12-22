"""Accessi ai dispositivi nel file .env: ACCESSO_<n>_IP / _DRIVER / _UTENTE / _PASSWORD (valori tra apici singoli)."""
import os
import re
from pathlib import Path

CAMPI = ("IP", "DRIVER", "UTENTE", "PASSWORD")
MAX_ACCESSI = 50


def _valore(riga: str) -> str:
    v = riga.split("=", 1)[1].strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == "'" else v


def leggi(percorso: Path) -> list[dict]:
    voci: dict[int, dict] = {}
    try:
        righe = percorso.read_text().splitlines()
    except OSError:
        return []
    for r in righe:
        m = re.fullmatch(r"ACCESSO_(\d+)_(IP|DRIVER|UTENTE|PASSWORD)=.*", r.strip())
        if m:
            voci.setdefault(int(m[1]), {"n": int(m[1])})[m[2].lower()] = _valore(r.strip())
    return [v for _, v in sorted(voci.items()) if v.get("ip")]


def salva(percorso: Path, ip: str, driver: str, utente: str, password: str) -> int:
    """Aggiunge l'accesso (o sostituisce quello dello stesso IP) e riscrive il file nello stesso inode: serve a un bind mount di un file solo."""
    for v in (driver, utente, password):
        if re.search(r"['\n\r\x00]", v):
            raise ValueError("apice singolo e a capo non sono ammessi")
    esistenti = leggi(percorso)
    n = next((v["n"] for v in esistenti if v["ip"] == ip), None)
    if n is None:
        if len(esistenti) >= MAX_ACCESSI:
            raise ValueError("troppi accessi salvati")
        n = max([v["n"] for v in esistenti] + [0]) + 1
    righe = [r for r in percorso.read_text().splitlines() if not re.match(rf"\s*ACCESSO_{n}_", r)]
    righe += [f"ACCESSO_{n}_{c}='{v}'" for c, v in zip(CAMPI, (ip, driver, utente, password))]
    with open(percorso, "r+") as f:
        f.seek(0)
        f.write("\n".join(righe) + "\n")
        f.truncate()
    return n


def percorso_env() -> Path:
    return Path(os.environ.get("OWLNEST_ENV_FILE", "/run/owlnest.env"))
