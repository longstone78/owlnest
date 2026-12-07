from owlnest.firmware import da_aggiornare, riassumi

CONTROLLO = """in_corso=0
fase=controlla inizio=1796592191
ASU-Server     https://sysupgrade.openwrt.org
Version-from   25.12.6 r33311-981c978eff (kernel 6.12.112)
Version-to     25.12.6 r33311-981c978eff (kernel 6.12.112)
Package-name          Installed   Available
  apk-mbedtls         3.0.1-r1    3.0.2-r1
38 packages are out-of-date
There are 0 missing and 1 modified default packages
It is safe to proceed with an upgrade (re-run with '--verbose' for details)
fine=0 1796592230
"""


def test_riassumi_controllo():
    r = riassumi(CONTROLLO)
    assert r["fase"] == "controlla" and r["in_corso"] is False
    assert r["da"] == r["a"] == "25.12.6 r33311-981c978eff"
    assert r["pacchetti_vecchi"] == 38 and r["sicuro"] is True and r["codice"] == 0
    assert r["inizio"] == 1796592191 and r["fine"] == 1796592230
    assert da_aggiornare(r)


def test_riassumi_in_corso_senza_fine():
    r = riassumi("in_corso=1\nfase=aggiorna inizio=10\nBuilding image\n")
    assert r["in_corso"] and r["fase"] == "aggiorna" and r["codice"] is None
    assert r["ultima"] == "Building image"
    assert not da_aggiornare(r)


def test_errore_e_niente_da_fare():
    r = riassumi("in_corso=0\nfase=controlla inizio=1\nERROR: server non raggiungibile\nfine=1 2\n")
    assert r["errori"] == ["ERROR: server non raggiungibile"] and r["sicuro"] is False
    assert not da_aggiornare(r)
    aggiornato = CONTROLLO.replace("38 packages are out-of-date\n", "")
    assert not da_aggiornare(riassumi(aggiornato))


def test_release_nuova():
    r = riassumi(CONTROLLO.replace("Version-to     25.12.6 r33311", "Version-to     25.12.7 r33400")
                 .replace("38 packages are out-of-date\n", ""))
    assert r["a"].startswith("25.12.7") and da_aggiornare(r)


def test_vuoto():
    r = riassumi("")
    assert r["fase"] is None and not r["in_corso"]
