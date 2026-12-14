from owlnest.diagnosi import diagnosi
from owlnest.sources import collegamento

SU = {"stato": "up"}
BENE = dict(inoltri=[], vpn={"server": {"attivo": False}, "dispositivi": []}, firmware={"aggiornamenti": 0},
            certificati=[{"nome": "a", "stato": "ok"}], wifi={"sicurezza": "wpa2/3", "ospiti": False})


def per_titolo(righe):
    return {r["titolo"]: r for r in righe}


def test_tutto_a_posto():
    r = diagnosi(SU, SU, {}, [{"nome": "ap", "online": True, "config": "applied", "versione": "OpenWrt 25.12.6"}], "25.12.6", **BENE)
    assert {x["esito"] for x in r} == {"ok"}


def test_fonti_guaste_non_sono_mai_a_posto():
    guaste = {k: TimeoutError() for k in BENE}
    r = per_titolo(diagnosi(SU, {}, {"opnsense": "x"}, [{"nome": "ap", "online": False, "config": None, "versione": None}], None, **guaste))
    assert all(r[t]["esito"] != "ok" for t in r)
    assert r["ap"]["esito"] == "errore" and r["WAN"]["testo"] == "non verificabile"


def test_porte_aperte_e_certificati():
    casi = {**BENE, "inoltri": [{"attivo": True, "porta_esterna": "443", "ip": "10.0.0.2"}, {"attivo": False}],
            "certificati": [{"nome": "web", "stato": "scaduto"}]}
    r = per_titolo(diagnosi(SU, SU, {}, [], "25.12.6", **casi))
    assert r["Porte aperte verso Internet"]["testo"] == "443 → 10.0.0.2"
    assert r["Certificati"]["esito"] == "attenzione"


def test_collegamento_wifi():
    assert collegamento({"tx": {"ht": True, "mcs": 15, "mhz": 40}, "noise": -95, "connected_time": 60}) == {
        "standard": "Wi‑Fi 4", "larghezza": 40, "flussi": 2, "rumore": -95, "da_secondi": 60}
    assert collegamento({"tx": {"he": True, "nss": 2, "mhz": 80}})["standard"] == "Wi‑Fi 6"
