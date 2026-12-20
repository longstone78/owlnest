"""Costruttore dal MAC (elenco IEEE locale) e riconoscimento dei MAC privati (casuali)."""
from functools import lru_cache
from pathlib import Path

# Telefoni e PC con MAC casuale: il costruttore si indovina dal nome DHCP.
NOMI = (("galaxy", "Samsung"), ("samsung", "Samsung"), ("iphone", "Apple"), ("ipad", "Apple"), ("macbook", "Apple"),
        ("apple", "Apple"), ("pixel", "Google"), ("huawei", "Huawei"), ("xiaomi", "Xiaomi"), ("redmi", "Xiaomi"),
        ("oneplus", "OnePlus"), ("oppo", "OPPO"), ("android", "Android"))


@lru_cache(maxsize=1)
def _tabella() -> dict[str, str]:
    p = Path(__file__).parent / "data" / "oui.tsv"
    if not p.exists():
        return {}
    return dict(r.split("\t", 1) for r in p.read_text(encoding="utf-8").splitlines() if "\t" in r)


def mac_privato(mac: str) -> bool:
    """Bit 'amministrato localmente' del primo byte: MAC casuale di telefono/PC, non assegnato a un costruttore."""
    try:
        return bool(int(mac[:2], 16) & 2)
    except ValueError:
        return False


def produttore(mac: str, nome: str = "") -> str:
    if not mac_privato(mac):
        return _tabella().get(mac.replace(":", "")[:6].lower(), "")
    n = nome.lower()
    return next((v for k, v in NOMI if k in n), "")
