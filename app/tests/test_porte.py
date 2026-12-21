import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("sonda", Path(__file__).parents[2] / "tools" / "sonda_porte.py")
sonda = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sonda)


def test_foglie_sceglie_la_porta_meno_comune():
    r = {m: {"visto": True, "porte": p} for m, p in {
        "a": [["m", 4], ["m", 5]], "b": [["m", 4], ["m", 3]], "c": [["m", 4], ["m", 3]], "d": [["m", 4], ["m", 2]], "e": [["m", 4], ["m", 5]]}.items()}
    orig = sonda.origine(r)
    assert orig == [["m", 4]]
    sonda.foglie(r, orig)
    assert r["d"]["foglia"] == [["m", 2]] and r["a"]["foglia"] == [["m", 5]]


def test_origine_serve_almeno_quattro_percorsi():
    assert sonda.origine({"a": {"visto": True, "porte": [["m", 1]]}}) == []
