import re
from pathlib import Path


def test_nomi_bridge_entro_15_caratteri():
    """Linux tronca/rifiuta interfacce oltre 15 caratteri: br-<nome> deve starci."""
    s = (Path(__file__).parents[2] / "openwisp" / "setup_openwisp.py").read_text()
    bridge = re.findall(r'"name": "([^"]+)",\s*"type": "bridge"', s)
    assert bridge and all(len("br-" + n) <= 15 for n in bridge), bridge
