import json
import re
import sys
from pathlib import Path

RADICE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RADICE / "tools"))
import i18n_estrai  # noqa: E402

EN = json.loads((RADICE / "app" / "owlnest" / "static" / "i18n" / "en.json").read_text())


def test_ogni_testo_ha_la_traduzione_inglese():
    mancanti = [k for k in i18n_estrai.tutte() if k not in EN]
    assert not mancanti, f"missing English for: {mancanti[:10]} (run tools/i18n_estrai.py)"


def test_segnaposto_coerenti():
    for k, v in EN.items():
        n = k.count("{}")
        indici = [int(x) for x in re.findall(r"\{(\d+)\}", v)]
        if indici:
            assert max(indici) < n, (k, v)
        else:
            assert v.count("{}") == n, (k, v)
